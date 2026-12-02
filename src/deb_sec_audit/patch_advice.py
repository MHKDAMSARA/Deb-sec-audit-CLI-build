"""How to install missing Windows and macOS security updates (remediation scripts).

Installing OS updates restarts the computer, so the remediation scripts list them
for manual action instead of applying them.
"""

from __future__ import annotations

from deb_sec_audit.cve_scanner import OSPatchStatus

OS_UPDATES_ID = "os.updates"
CATALOG_SEARCH = "https://www.catalog.update.microsoft.com/Search.aspx?q="


def os_update_advice(patch: OSPatchStatus | None, system: str) -> str | None:
    """How to install the missing OS security updates; ``None`` when up to date."""
    if patch is None or not patch.missing_updates:
        return None
    if system == "windows":
        kb = patch.latest_update or ""
        catalog = f", or download {kb} from {CATALOG_SEARCH}{kb}" if kb.startswith("KB") else ""
        return f"Settings > Windows Update > Check for updates{catalog}; then restart"
    return (
        "System Settings > General > Software Update, or: "
        "sudo softwareupdate --install --all --restart"
    )


def os_update_comments(patch: OSPatchStatus | None, system: str) -> list[str]:
    """Manual-review comment lines for missing OS security updates."""
    advice = os_update_advice(patch, system)
    if patch is None or advice is None:
        return []
    latest = f"{patch.latest} ({patch.latest_update})" if patch.latest_update else patch.latest
    return [
        f"# [{OS_UPDATES_ID}] Install the missing {patch.vendor} security updates",
        f"#     current: {patch.installed}  expected: {latest}",
        f"#     missing: {', '.join(patch.missing_updates)}",
        f"#     suggestion: {advice}",
    ]
