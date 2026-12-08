"""Screens for PQSB (Practical Quantum Safe Bitcoin) vaults. EXPERIMENTAL: see docs/pqsb.md."""
from dataclasses import dataclass

from seedsigner.gui.components import FormattedAddress, GUIConstants, TextArea

from .screen import ButtonListScreen



@dataclass
class PQSBVaultDetailsScreen(ButtonListScreen):
    """The vault's id (fingerprint, level, index) and its whole address, above the buttons."""
    headline: str = None
    address: str = None

    def __post_init__(self):
        self.is_bottom_list = True
        super().__post_init__()

        headline = TextArea(
            text=self.headline,
            font_color=GUIConstants.ACCENT_COLOR,
            auto_line_break=False,
            screen_y=self.top_nav.height + GUIConstants.COMPONENT_PADDING,
        )
        address = FormattedAddress(
            width=self.canvas_width - 2*GUIConstants.EDGE_PADDING,
            screen_x=GUIConstants.EDGE_PADDING,
            address=self.address,
            font_size=20,
        )

        # Center the pair in the space between the top nav and the buttons
        free = self.buttons[0].screen_y - self.top_nav.height
        content = headline.height + GUIConstants.COMPONENT_PADDING + address.height
        headline.screen_y = self.top_nav.height + max(0, int((free - content) / 2))
        address.screen_y = headline.screen_y + headline.height + GUIConstants.COMPONENT_PADDING

        self.components.append(headline)
        self.components.append(address)



@dataclass
class PQSBSpendOverviewScreen(ButtonListScreen):
    """The vault being spent and the totals: one "label: value" row each."""
    headline: str = None
    rows: list = None               # [(label, value), ...]

    def __post_init__(self):
        self.is_bottom_list = True
        super().__post_init__()

        components = [TextArea(
            text=self.headline,
            font_color=GUIConstants.ACCENT_COLOR,
            auto_line_break=False,
        )]
        for label, value in self.rows or []:
            components.append(TextArea(
                text=f"{label}: {value}",
                auto_line_break=False,
            ))

        # A bit more room below the headline than between the rows
        gaps = [int(GUIConstants.COMPONENT_PADDING * 1.5)] + [GUIConstants.COMPONENT_PADDING] * (len(components) - 2)
        free = self.buttons[0].screen_y - self.top_nav.height
        content = sum(c.height for c in components) + sum(gaps)
        screen_y = self.top_nav.height + max(0, int((free - content) / 2))
        for c, gap in zip(components, gaps + [0]):
            c.screen_y = screen_y
            screen_y += c.height + gap
            self.components.append(c)
