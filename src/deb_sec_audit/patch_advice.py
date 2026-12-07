"""How to install missing Windows and macOS security updates (remediation scripts).

Installing OS updates restarts the computer, so the remediation scripts list them
for manual action instead of applying them.
"""

from __future__ import annotations

from deb_sec_audit._utils import one_line
from deb_sec_audit.cve_scanner import OSPatchStatus

OS_UPDATES_ID = "os.updates"
CATALOG_SEARCH = "https://www.catalog.update.microsoft.com/Search.aspx?q="


def os_update_advice(patch: OSPatchStatus | None, system: str) -> str | None:
    """How to install the missing OS security updates; ``None`` when up to date."""
    if patch is None or not patch.missing_updates:
        return None
    if system == "windows":
        kb = one_line(patch.latest_update or "")
        catalog = f", or download {kb} from {CATALOG_SEARCH}{kb}" if kb.startswith("KB") else ""
        return f"Settings > Windows Update > Check for updates{catalog}; then restart"
    return (
        "System Settings > General > Software Update, or: "
        "sudo softwareupdate --install --all --restart"
    )


def os_update_comments(patch: OSPatchStatus | None, system: str) -> list[str]:
    """Manual-review comment lines for missing OS security updates.

    Release names and versions come from vendor feeds, so each value is kept on its
    comment line (:func:`one_line`): a line break in a feed must not become a command.
    """
    advice = os_update_advice(patch, system)
    if patch is None or advice is None:
        return []
    latest = f"{patch.latest} ({patch.latest_update})" if patch.latest_update else patch.latest
    return [
        f"# [{OS_UPDATES_ID}] Install the missing {one_line(patch.vendor)} security updates",
        f"#     current: {one_line(patch.installed)}  expected: {one_line(latest)}",
        f"#     missing: {one_line(', '.join(patch.missing_updates))}",
        f"#     suggestion: {one_line(advice)}",
    ]
