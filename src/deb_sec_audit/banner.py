"""Start-up banner, shown only in interactive terminals.

Never printed into ``--json`` output, SARIF files, pipes or redirected output, and
disabled with ``--no-banner`` or ``DEB_SEC_AUDIT_NO_BANNER=1``.
"""

from __future__ import annotations

import os

from rich.console import Console
from rich.text import Text

from deb_sec_audit import __author__, __email__, __version__

BANNER_ENV = "DEB_SEC_AUDIT_NO_BANNER"

#: "ANSI Shadow" block letters, six rows per glyph.
_GLYPHS: dict[str, tuple[str, ...]] = {
    "D": ("██████╗ ", "██╔══██╗", "██║  ██║", "██║  ██║", "██████╔╝", "╚═════╝ "),
    "E": ("███████╗", "██╔════╝", "█████╗  ", "██╔══╝  ", "███████╗", "╚══════╝"),
    "B": ("██████╗ ", "██╔══██╗", "██████╔╝", "██╔══██╗", "██████╔╝", "╚═════╝ "),
    "S": ("███████╗", "██╔════╝", "███████╗", "╚════██║", "███████║", "╚══════╝"),
    "C": (" ██████╗", "██╔════╝", "██║     ", "██║     ", "╚██████╗", " ╚═════╝"),
    " ": ("    ",) * 6,
}
#: Top-to-bottom colour gradient for the six logo rows.
GRADIENT: tuple[str, ...] = (
    "bright_cyan",
    "cyan",
    "deep_sky_blue1",
    "dodger_blue1",
    "slate_blue1",
    "medium_purple1",
)
TAGLINE = "Linux · Windows · macOS security auditor"


def logo_lines(word: str = "DEB SEC") -> list[str]:
    return ["".join(_GLYPHS[ch][row] for ch in word) for row in range(6)]


def banner_enabled(console: Console, *, disabled: bool = False) -> bool:
    """True only for an interactive terminal with the banner not switched off."""
    if disabled or os.environ.get(BANNER_ENV, "").strip() not in {"", "0"}:
        return False
    return console.is_terminal


def _wide(width: int) -> bool:
    return width >= max(len(line) for line in logo_lines()) + 2


def render_banner(width: int) -> Text:
    """The banner as rich ``Text``: block letters, or a compact header when narrow."""
    text = Text()
    if _wide(width):
        for line, colour in zip(logo_lines(), GRADIENT, strict=True):
            text.append(f" {line}\n", style=f"bold {colour}")
        text.append(f"      A U D I T   v{__version__}\n", style="bold white")
        text.append(f"      {TAGLINE}\n", style="white")
        text.append("      by ", style="dim")
    else:
        text.append(f"━━ deb-sec-audit v{__version__} ━━\n", style="bold cyan")
        text.append(f"{TAGLINE}\n", style="bold white")
        text.append("by ", style="dim")
    text.append(__author__, style="bold")
    text.append(f" <{__email__}>", style="cyan")
    return text


def print_banner(console: Console) -> None:
    wide = _wide(console.width)
    console.print(render_banner(console.width), no_wrap=wide, overflow="crop" if wide else "fold")
    console.print()
