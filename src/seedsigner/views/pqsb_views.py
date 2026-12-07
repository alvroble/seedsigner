"""PQSB (Practical Quantum Safe Bitcoin) Views. EXPERIMENTAL reference design: see docs/pqsb.md.

Two flows:
* Tools > PQSB vault: pick a seed, a level and a vault index; show the vault's address and export the vault (its
  script and where it comes from) to the coordinator as an animated UR "bytes" QR.
* Scanning a PSBT whose input carries the PQSB proprietary field: PSBTOverviewView redirects here. The device checks
  the PSBT against the seed, shows what it pays, runs the PQSB search, and returns the PSBT with its final witness.
"""
import logging
import threading
import time
from dataclasses import dataclass

from gettext import gettext as _

from seedsigner.gui.components import FontAwesomeIconConstants, GUIConstants, SeedSignerIconConstants
from seedsigner.gui.screens.screen import (RET_CODE__BACK_BUTTON, ButtonListScreen, ButtonOption,
                                           DireWarningScreen, LargeIconStatusScreen, QRDisplayScreen, WarningScreen)
from seedsigner.models.encode_qr import BaseFountainQrEncoder
from seedsigner.models.settings_definition import SettingsConstants
from seedsigner.models.threads import BaseThread
from seedsigner.views.view import BackStackView, Destination, MainMenuView, View

logger = logging.getLogger(__name__)

VAULTS_PER_PAGE = 5


def _embit_network(settings) -> str:
    return SettingsConstants.map_network_to_embit(settings.get_value(SettingsConstants.SETTING__NETWORK))


def _sats(v: int) -> str:
    return f"{v:,} sats"


def _duration(seconds: float) -> str:
    if seconds < 90:
        return f"{seconds:.0f} s"
    if seconds < 90 * 60:
        return f"{seconds / 60:.0f} min"
    if seconds < 48 * 3600:
        return f"{seconds / 3600:.1f} h"
    return f"{seconds / 86400:.1f} days"


# Rough Python search rates in tries a second, for the estimate shown before signing. A guess until measured on
# the device: tests/test_pqsb.py and docs/pqsb.md say how to measure it.
ESTIMATED_RATE = 20_000



@dataclass
class UrBytesQrEncoder(BaseFountainQrEncoder):
    """An animated UR "bytes" QR of any payload."""
    payload: bytes = None

    def __post_init__(self):
        from urtypes.bytes import Bytes
        from seedsigner.helpers.ur2.ur import UR
        from seedsigner.helpers.ur2.ur_encoder import UREncoder
        super().__post_init__()
        self.ur2_encode = UREncoder(ur=UR("bytes", Bytes(self.payload).to_cbor()), max_fragment_len=self.qr_max_fragment_size)



"""****************************************************************************
    Vault export
****************************************************************************"""
class PQSBVaultSelectSeedView(View):
    def run(self):
        seeds = self.controller.storage.seeds
        if not seeds:
            self.run_screen(
                WarningScreen,
                title=_("PQSB vault"),
                status_headline=_("No seed loaded"),
                text=_("Load a seed first, then come back to Tools."),
                button_data=[ButtonOption("OK")],
            )
            return Destination(BackStackView)

        network = self.settings.get_value(SettingsConstants.SETTING__NETWORK)
        button_data = [ButtonOption(seed.get_fingerprint(network), SeedSignerIconConstants.FINGERPRINT) for seed in seeds]
        selected_menu_num = self.run_screen(
            ButtonListScreen,
            title=_("PQSB vault"),
            is_button_text_centered=False,
            button_data=button_data,
        )
        if selected_menu_num == RET_CODE__BACK_BUTTON:
            return Destination(BackStackView)
        return Destination(PQSBVaultLevelView, view_args=dict(seed_num=selected_menu_num))



class PQSBVaultLevelView(View):
    def __init__(self, seed_num: int):
        super().__init__()
        self.seed_num = seed_num

    def run(self):
        from seedsigner.pqsb.vault import DEVICE_LEVELS, expected_tries
        button_data = []
        for level in DEVICE_LEVELS:
            eta = _duration(expected_tries(level) / ESTIMATED_RATE)
            button_data.append(ButtonOption(f"Level {level} (~{eta})", return_data=level))
        selected_menu_num = self.run_screen(
            ButtonListScreen,
            title=_("PQSB level"),
            is_button_text_centered=False,
            button_data=button_data,
        )
        if selected_menu_num == RET_CODE__BACK_BUTTON:
            return Destination(BackStackView)
        return Destination(PQSBVaultIndexView, view_args=dict(seed_num=self.seed_num, level=button_data[selected_menu_num].return_data))



class PQSBVaultIndexView(View):
    NEXT = ButtonOption("Next vaults", SeedSignerIconConstants.CHEVRON_RIGHT)

    def __init__(self, seed_num: int, level: int, start_index: int = 0):
        super().__init__()
        self.seed_num, self.level, self.start_index = seed_num, level, start_index

    def run(self):
        button_data = [ButtonOption(f"Vault #{i}", return_data=i) for i in range(self.start_index, self.start_index + VAULTS_PER_PAGE)]
        button_data.append(self.NEXT)
        selected_menu_num = self.run_screen(
            ButtonListScreen,
            title=_("Level {}").format(self.level),
            is_button_text_centered=False,
            button_data=button_data,
        )
        if selected_menu_num == RET_CODE__BACK_BUTTON:
            return Destination(BackStackView)
        if button_data[selected_menu_num] == self.NEXT:
            return Destination(PQSBVaultIndexView, view_args=dict(seed_num=self.seed_num, level=self.level, start_index=self.start_index + VAULTS_PER_PAGE))
        return Destination(PQSBVaultDetailsView, view_args=dict(seed_num=self.seed_num, level=self.level, index=button_data[selected_menu_num].return_data))



class PQSBVaultDetailsView(View):
    EXPORT = ButtonOption("Export to coordinator", SeedSignerIconConstants.QRCODE)
    ADDRESS_QR = ButtonOption("Address QR", SeedSignerIconConstants.QRCODE)

    def __init__(self, seed_num: int, level: int, index: int):
        super().__init__()
        self.seed_num, self.level, self.index = seed_num, level, index

    def run(self):
        from seedsigner.pqsb.vault import device_vault
        seed = self.controller.storage.seeds[self.seed_num]
        vault, _lock = device_vault(seed.seed_bytes, _embit_network(self.settings), self.level, self.index)

        button_data = [self.EXPORT, self.ADDRESS_QR]
        selected_menu_num = self.run_screen(
            LargeIconStatusScreen,
            title=_("PQSB vault"),
            status_icon_name=SeedSignerIconConstants.FINGERPRINT,
            status_color=GUIConstants.ACCENT_COLOR,
            status_headline=f"{vault.fingerprint.hex()} L{self.level} #{self.index}",
            text=vault.address,
            button_data=button_data,
        )
        if selected_menu_num == RET_CODE__BACK_BUTTON:
            return Destination(BackStackView)

        return Destination(PQSBVaultQRView, view_args=dict(seed_num=self.seed_num, level=self.level, index=self.index,
                                                           export=button_data[selected_menu_num] == self.EXPORT))



class PQSBVaultQRView(View):
    """The vault export (animated UR bytes, for the coordinator) or the address alone."""
    def __init__(self, seed_num: int, level: int, index: int, export: bool = True):
        super().__init__()
        self.seed_num, self.level, self.index, self.export = seed_num, level, index, export

    def run(self):
        from seedsigner.pqsb.vault import device_vault
        seed = self.controller.storage.seeds[self.seed_num]
        vault, _lock = device_vault(seed.seed_bytes, _embit_network(self.settings), self.level, self.index)
        if self.export:
            qr_encoder = UrBytesQrEncoder(payload=vault.to_payload(), qr_density=self.settings.get_value(SettingsConstants.SETTING__QR_DENSITY))
        else:
            from seedsigner.models.encode_qr import GenericStaticQrEncoder
            qr_encoder = GenericStaticQrEncoder(data=vault.address)
        self.run_screen(QRDisplayScreen, qr_encoder=qr_encoder)
        return Destination(PQSBVaultDetailsView, view_args=dict(seed_num=self.seed_num, level=self.level, index=self.index), skip_current_view=True)



"""****************************************************************************
    Signing
****************************************************************************"""
class PQSBOverviewView(View):
    """Checks the PQSB PSBT against the selected seed and shows what it pays."""
    REVIEW = ButtonOption("Review outputs")
    SIGN = ButtonOption("Sign (PQSB search)", SeedSignerIconConstants.CHECK)

    def __init__(self):
        super().__init__()
        from seedsigner.pqsb.vault import PQSBError, parse_spend
        self.summary = None
        try:
            summary, lock = parse_spend(self.controller.psbt, self.controller.psbt_seed.seed_bytes, _embit_network(self.settings))
        except PQSBError as e:
            self.set_redirect(Destination(PQSBErrorView, view_args=dict(message=str(e)), clear_history=True))
            return
        self.controller.pqsb_spend = (summary, lock)
        self.summary = summary

    def run(self):
        s = self.summary
        text = _("Send {}").format(_sats(s.spend_amount))
        if s.change:
            text += "\n" + _("Change {}").format(_sats(s.change_amount))
        text += "\n" + _("Fee {}").format(_sats(s.fee))

        button_data = [self.REVIEW, self.SIGN]
        selected_menu_num = self.run_screen(
            LargeIconStatusScreen,
            title=_("PQSB spend"),
            status_icon_name=SeedSignerIconConstants.FINGERPRINT,
            status_color=GUIConstants.ACCENT_COLOR,
            status_headline=_("Vault #{} L{}").format(s.vault.index, s.vault.level),
            text=text,
            button_data=button_data,
        )
        if selected_menu_num == RET_CODE__BACK_BUTTON:
            return Destination(BackStackView)
        if button_data[selected_menu_num] == self.REVIEW:
            return Destination(PQSBOutputView, view_args=dict(output_num=0))
        return Destination(PQSBSignView)



class PQSBOutputView(View):
    """Steps through the destinations, then the change vaults."""
    NEXT = ButtonOption("Next")

    def __init__(self, output_num: int = 0):
        super().__init__()
        self.output_num = output_num

    def run(self):
        summary, _lock = self.controller.pqsb_spend
        outputs = [(_("Will send"), addr, v) for addr, v in summary.destinations]
        outputs += [(_("Change to vault #{}").format(cv.index), cv.address, v) for cv, v in summary.change]
        title, address, value = outputs[self.output_num]
        selected_menu_num = self.run_screen(
            LargeIconStatusScreen,
            title=title,
            status_icon_name=SeedSignerIconConstants.QRCODE,
            status_color=GUIConstants.ACCENT_COLOR,
            status_headline=_sats(value),
            text=address,
            button_data=[self.NEXT],
        )
        if selected_menu_num == RET_CODE__BACK_BUTTON:
            return Destination(BackStackView)
        if self.output_num + 1 < len(outputs):
            return Destination(PQSBOutputView, view_args=dict(output_num=self.output_num + 1))
        return Destination(PQSBOverviewView, skip_current_view=True)



class PQSBProgressThread(BaseThread):
    """A loading screen whose text shows the search's tries."""

    def __init__(self, expected: float):
        super().__init__()
        self.expected = expected
        self.tries = 0
        self.started = time.time()
        self.lock = threading.Lock()

    def update(self, tries: int):
        with self.lock:
            self.tries = tries

    def run(self):
        from seedsigner.gui.components import TextArea
        from seedsigner.gui.renderer import Renderer
        renderer: Renderer = Renderer.get_instance()
        while self.keep_running:
            with self.lock:
                tries = self.tries
            elapsed = max(time.time() - self.started, 1e-3)
            rate = tries / elapsed
            lines = [_("PQSB search"), _("{:,} tries").format(tries), _("{:.0f}% of expected").format(100 * tries / self.expected)]
            if rate > 0:
                lines.append(_("{:,.0f}/s, {} so far").format(rate, _duration(elapsed)))
            with renderer.lock:
                renderer.draw.rectangle((0, 0, renderer.canvas_width, renderer.canvas_height), fill=GUIConstants.BACKGROUND_COLOR)
                TextArea(text="\n".join(lines), screen_y=int(renderer.canvas_height / 3)).render()
                renderer.show_image()
            time.sleep(1)



class PQSBSignView(View):
    def run(self):
        from seedsigner.pqsb.vault import PQSBError, sign_spend, trim_signed

        summary, lock = self.controller.pqsb_spend
        eta = _duration(summary.expected_tries / ESTIMATED_RATE)
        selected_menu_num = self.run_screen(
            WarningScreen,
            title=_("PQSB search"),
            status_headline=_("About {} here").format(eta),
            text=_("~{:,.0f} tries expected. Keep the device powered.").format(summary.expected_tries),
            button_data=[ButtonOption("Start search")],
        )
        if selected_menu_num == RET_CODE__BACK_BUTTON:
            return Destination(BackStackView)

        progress = PQSBProgressThread(expected=summary.expected_tries)
        progress.start()
        try:
            result = sign_spend(self.controller.psbt, lock, progress=progress.update)
        except PQSBError as e:
            return Destination(PQSBErrorView, view_args=dict(message=str(e)), clear_history=True)
        finally:
            progress.stop()
        logger.info("PQSB spend found: %s tries in %.1f s, txid %s", f"{result.tries:,}", result.seconds, result.txid)
        self.controller.psbt = trim_signed(self.controller.psbt)
        self.controller.pqsb_spend = None
        from seedsigner.views.psbt_views import PSBTSignedQRDisplayView
        return Destination(PSBTSignedQRDisplayView, clear_history=True)



class PQSBErrorView(View):
    def __init__(self, message: str):
        super().__init__()
        self.message = message

    def run(self):
        self.run_screen(
            DireWarningScreen,
            title=_("PQSB error"),
            status_headline=_("Cannot sign"),
            text=self.message,
            button_data=[ButtonOption("Discard")],
            show_back_button=False,
        )
        self.controller.psbt = None
        self.controller.psbt_parser = None
        self.controller.pqsb_spend = None
        return Destination(MainMenuView, clear_history=True)
