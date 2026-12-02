"""Native macOS host audit (macOS 12 Monterey and later, Intel and Apple silicon).

Checks the settings the CIS Apple macOS benchmarks cover, using only built-in,
read-only tools (``fdesetup``, ``spctl``, ``csrutil``, ``socketfilterfw``,
``launchctl``, ``sysadminctl``, ``netstat``, ``lsof`` and ``sw_vers``) plus the system
preference plists. Values set by configuration profiles in ``/Library/Managed
Preferences`` take precedence. When Remote Login is on, the OpenSSH controls run
against ``/etc/ssh/sshd_config`` exactly as on Linux.

No root is needed. Under ``sudo``, every user's socket owners and ``sshd -T`` become
available. Every parser is pure and unit-tested against captured command output.
"""

from __future__ import annotations

import os
import platform
import plistlib
import re
from collections.abc import Sequence
from dataclasses import replace
from pathlib import Path
from typing import Any

from deb_sec_audit._utils import CommandResult, CommandRunner, run_command
from deb_sec_audit.hardening import (
    DEFAULT_LIMITS,
    FAIL,
    PASS,
    CheckResult,
    ControlSpec,
    HardeningReport,
    Limits,
    ListeningSocket,
    check_sshd,
)

FDESETUP = "/usr/bin/fdesetup"
SPCTL = "/usr/sbin/spctl"
CSRUTIL = "/usr/bin/csrutil"
SOCKETFILTERFW = "/usr/libexec/ApplicationFirewall/socketfilterfw"
LAUNCHCTL = "/bin/launchctl"
SYSADMINCTL = "/usr/sbin/sysadminctl"
NETSTAT = "/usr/sbin/netstat"
LSOF = "/usr/sbin/lsof"
SW_VERS = "/usr/bin/sw_vers"

PREFERENCES_DIR = "Library/Preferences"
MANAGED_PREFERENCES_DIR = "Library/Managed Preferences"
SOFTWARE_UPDATE_DOMAIN = "com.apple.SoftwareUpdate"
LOGINWINDOW_DOMAIN = "com.apple.loginwindow"
ALF_DOMAIN = "com.apple.alf"
LAUNCHD_DISABLED_DB = "/private/var/db/com.apple.xpc.launchd/disabled.plist"
SSHD_CONFIG = "etc/ssh/sshd_config"
#: UDP sockets in the dynamic range are client sockets that churn between scans.
EPHEMERAL_PORT_START = 49152
MAX_SCREEN_LOCK_DELAY = DEFAULT_LIMITS.screen_lock_max_delay


def _plist_path(domain: str, managed: bool = False) -> str:
    base = MANAGED_PREFERENCES_DIR if managed else PREFERENCES_DIR
    return f"/{base}/{domain}.plist"


def _output(result: CommandResult | None) -> str | None:
    """stdout and stderr together (several tools report on stderr); ``None`` if missing."""
    if result is None:
        return None
    return "\n".join(part for part in (result.stdout, result.stderr) if part).strip()


def _first_line(text: str) -> str:
    return text.strip().splitlines()[0].strip() if text.strip() else ""


def read_plist(path: Path) -> dict[str, Any] | None:
    """Read an XML or binary plist; ``None`` when missing, unreadable or not a dict."""
    try:
        with path.open("rb") as handle:
            data = plistlib.load(handle)
    except Exception:  # plistlib raises several unrelated types on malformed input
        return None
    return data if isinstance(data, dict) else None


def preference(root: Path, domain: str, key: str) -> tuple[Any, str] | None:
    """``(value, plist path)`` with configuration profiles taking precedence."""
    for managed in (True, False):
        path = _plist_path(domain, managed)
        data = read_plist(root / path.lstrip("/"))
        if data is not None and key in data:
            return data[key], path
    return None


def _truthy(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    return str(value).strip().lower() in {"1", "yes", "true", "on"}


# --------------------------------------------------------------------------------------
# Encryption and platform integrity
# --------------------------------------------------------------------------------------

FILEVAULT = ControlSpec(
    "mac.filevault",
    "encryption",
    "FileVault disk encryption",
    "on",
    "HIGH",
    FDESETUP,
    "System Settings > Privacy & Security > FileVault (store the recovery key safely), "
    "or: sudo fdesetup enable",
)
GATEKEEPER = ControlSpec(
    "mac.gatekeeper",
    "integrity",
    "Gatekeeper enabled",
    "assessments enabled",
    "HIGH",
    SPCTL,
    "sudo spctl --global-enable (macOS 15+) or sudo spctl --master-enable",
)
SIP = ControlSpec(
    "mac.sip",
    "integrity",
    "System Integrity Protection enabled",
    "enabled",
    "HIGH",
    CSRUTIL,
    "Start up in macOS Recovery and run: csrutil enable",
)


def check_filevault(runner: CommandRunner) -> CheckResult:
    text = _output(runner([FDESETUP, "status"]))
    if text is None:
        return FILEVAULT.skip("fdesetup not available")
    evidence = f"fdesetup status: {_first_line(text)}"
    if re.search(r"Encryption in progress", text, re.IGNORECASE):
        return FILEVAULT.result(FAIL, "encryption in progress", evidence)
    if re.search(r"Decryption in progress", text, re.IGNORECASE):
        return FILEVAULT.result(FAIL, "decryption in progress", evidence)
    if re.search(r"FileVault is On", text, re.IGNORECASE):
        return FILEVAULT.result(PASS, "on", evidence)
    if re.search(r"FileVault is Off", text, re.IGNORECASE):
        return FILEVAULT.result(FAIL, "off", evidence)
    return FILEVAULT.skip(f"unrecognised fdesetup output: {_first_line(text)[:80]}")


def check_gatekeeper(runner: CommandRunner) -> CheckResult:
    text = _output(runner([SPCTL, "--status"]))
    if text is None:
        return GATEKEEPER.skip("spctl not available")
    evidence = f"spctl --status: {_first_line(text)}"
    if re.search(r"assessments enabled", text, re.IGNORECASE):
        return GATEKEEPER.result(PASS, "enabled", evidence)
    if re.search(r"assessments disabled", text, re.IGNORECASE):
        return GATEKEEPER.result(FAIL, "disabled", evidence)
    return GATEKEEPER.skip(f"unrecognised spctl output: {_first_line(text)[:80]}")


def check_sip(runner: CommandRunner) -> CheckResult:
    text = _output(runner([CSRUTIL, "status"]))
    if text is None:
        return SIP.skip("csrutil not available")
    match = re.search(r"System Integrity Protection status:\s*([a-z]+)", text, re.IGNORECASE)
    if match is None:
        return SIP.skip(f"unrecognised csrutil output: {_first_line(text)[:80]}")
    state = match.group(1).lower()
    evidence = f"csrutil status: {_first_line(text)}"
    if state == "enabled":
        return SIP.result(PASS, "enabled", evidence)
    if state == "unknown":
        return SIP.result(FAIL, "custom configuration (partly disabled)", evidence)
    return SIP.result(FAIL, state, evidence)


# --------------------------------------------------------------------------------------
# Application Firewall
# --------------------------------------------------------------------------------------

_ALF_PLIST = _plist_path(ALF_DOMAIN)
FIREWALL = ControlSpec(
    "mac.firewall",
    "firewall",
    "Application Firewall enabled",
    "on",
    "HIGH",
    _ALF_PLIST,
    f"System Settings > Network > Firewall, or: sudo {SOCKETFILTERFW} --setglobalstate on",
)
STEALTH = ControlSpec(
    "mac.firewall.stealth",
    "firewall",
    "Firewall stealth mode",
    "on",
    "MEDIUM",
    _ALF_PLIST,
    f"sudo {SOCKETFILTERFW} --setstealthmode on",
)
_FIREWALL_STATES = {0: "off", 1: "on", 2: "on (blocking all incoming connections)"}


def parse_firewall_state(text: str) -> int | None:
    """``socketfilterfw --getglobalstate`` -> 0 (off), 1 (on) or 2 (block all)."""
    match = re.search(r"State\s*=\s*(\d)", text)
    if match:
        return int(match.group(1))
    if re.search(r"firewall is (enabled|on)\b", text, re.IGNORECASE):
        return 1
    if re.search(r"firewall is (disabled|off)\b", text, re.IGNORECASE):
        return 0
    return None


def parse_stealth_mode(text: str) -> bool | None:
    match = re.search(r"stealth mode (?:is )?(on|enabled|off|disabled)\b", text, re.IGNORECASE)
    if match is None:
        return None
    return match.group(1).lower() in {"on", "enabled"}


def check_firewall(runner: CommandRunner, root: Path) -> list[CheckResult]:
    alf = read_plist(root / _ALF_PLIST.lstrip("/")) or {}

    text = _output(runner([SOCKETFILTERFW, "--getglobalstate"])) or ""
    state = parse_firewall_state(text)
    evidence = f"socketfilterfw --getglobalstate: {_first_line(text)}"
    if state is None and isinstance(alf.get("globalstate"), int):
        state, evidence = alf["globalstate"], f"{_ALF_PLIST} globalstate"
    if state is None:
        firewall = FIREWALL.skip("Application Firewall state unavailable")
    else:
        label = _FIREWALL_STATES.get(state, f"state {state}")
        firewall = FIREWALL.result(PASS if state in {1, 2} else FAIL, label, evidence)

    text = _output(runner([SOCKETFILTERFW, "--getstealthmode"])) or ""
    stealth_on = parse_stealth_mode(text)
    evidence = f"socketfilterfw --getstealthmode: {_first_line(text)}"
    if stealth_on is None and "stealthenabled" in alf:
        stealth_on, evidence = _truthy(alf["stealthenabled"]), f"{_ALF_PLIST} stealthenabled"
    if stealth_on is None:
        stealth = STEALTH.skip("stealth mode state unavailable")
    else:
        stealth = STEALTH.result(
            PASS if stealth_on else FAIL, "on" if stealth_on else "off", evidence
        )
    return [firewall, stealth]


# --------------------------------------------------------------------------------------
# Software Update
# --------------------------------------------------------------------------------------

_SU_PLIST = _plist_path(SOFTWARE_UPDATE_DOMAIN)
#: (control id, title, keys, severity); every key must be true for the control to pass.
UPDATE_CONTROLS: tuple[tuple[str, str, tuple[str, ...], str], ...] = (
    ("mac.updates.check", "Automatically check for updates", ("AutomaticCheckEnabled",), "MEDIUM"),
    (
        "mac.updates.download",
        "Download new updates when available",
        ("AutomaticDownload",),
        "MEDIUM",
    ),
    (
        "mac.updates.security",
        "Install Security Responses and system files",
        ("CriticalUpdateInstall", "ConfigDataInstall"),
        "HIGH",
    ),
    (
        "mac.updates.macos",
        "Install macOS updates automatically",
        ("AutomaticallyInstallMacOSUpdates",),
        "MEDIUM",
    ),
)
#: macOS behaviour when a key is absent from every plist.
UPDATE_DEFAULTS: dict[str, bool] = {
    "AutomaticCheckEnabled": True,
    "AutomaticDownload": True,
    "CriticalUpdateInstall": True,
    "ConfigDataInstall": True,
    "AutomaticallyInstallMacOSUpdates": False,
}
UPDATE_SPECS: dict[str, ControlSpec] = {
    control_id: ControlSpec(
        control_id,
        "patching",
        title,
        " and ".join(f"{key}=1" for key in keys),
        severity,
        _SU_PLIST,
        "System Settings > General > Software Update > Automatic updates, or: "
        + "; ".join(f"sudo defaults write {_SU_PLIST} {key} -bool true" for key in keys),
    )
    for control_id, title, keys, severity in UPDATE_CONTROLS
}


def check_software_update(root: Path) -> list[CheckResult]:
    results: list[CheckResult] = []
    for control_id, _title, keys, _severity in UPDATE_CONTROLS:
        spec = UPDATE_SPECS[control_id]
        values: list[str] = []
        sources: list[str] = []
        ok = True
        for key in keys:
            found = preference(root, SOFTWARE_UPDATE_DOMAIN, key)
            if found is None:
                enabled = UPDATE_DEFAULTS[key]
                values.append(f"{key}={int(enabled)} (default)")
            else:
                enabled = _truthy(found[0])
                values.append(f"{key}={int(enabled)}")
                sources.append(found[1])
            ok = ok and enabled
        evidence = ", ".join(sorted(set(sources))) if sources else "not set: macOS default"
        results.append(
            spec.result(
                PASS if ok else FAIL,
                ", ".join(values),
                evidence,
                location=sources[0] if sources else spec.location,
            )
        )
    return results


# --------------------------------------------------------------------------------------
# Sharing services
# --------------------------------------------------------------------------------------

#: (key, label, launchd label, TCP port, severity, how to turn it off)
SHARING_SERVICES: tuple[tuple[str, str, str, int, str, str], ...] = (
    (
        "remote-login",
        "Remote Login (SSH)",
        "com.openssh.sshd",
        22,
        "MEDIUM",
        "System Settings > General > Sharing > Remote Login, or: "
        "sudo systemsetup -setremotelogin off",
    ),
    (
        "screen-sharing",
        "Screen Sharing",
        "com.apple.screensharing",
        5900,
        "MEDIUM",
        "System Settings > General > Sharing > Screen Sharing, or: "
        "sudo launchctl disable system/com.apple.screensharing",
    ),
    (
        "file-sharing",
        "File Sharing (SMB)",
        "com.apple.smbd",
        445,
        "MEDIUM",
        "System Settings > General > Sharing > File Sharing",
    ),
    (
        "remote-apple-events",
        "Remote Apple Events",
        "com.apple.AEServer",
        3031,
        "LOW",
        "System Settings > General > Sharing > Remote Application Scripting, or: "
        "sudo systemsetup -setremoteappleevents off",
    ),
)
SHARING_SPECS: dict[str, ControlSpec] = {
    key: ControlSpec(
        f"mac.sharing.{key}",
        "sharing",
        f"{label} off",
        "off",
        severity,
        LAUNCHD_DISABLED_DB,
        how,
    )
    for key, label, _launchd, _port, severity, how in SHARING_SERVICES
}


def parse_launchctl_disabled(text: str) -> dict[str, bool]:
    """``launchctl print-disabled system`` -> ``{label: disabled}``.

    macOS 11+ prints ``=> disabled`` / ``=> enabled``; older releases print
    ``=> true`` (disabled) / ``=> false``.
    """
    states: dict[str, bool] = {}
    for match in re.finditer(r'"([^"]+)"\s*=>\s*(\w+)', text):
        value = match.group(2).lower()
        if value in {"disabled", "true"}:
            states[match.group(1)] = True
        elif value in {"enabled", "false"}:
            states[match.group(1)] = False
    return states


def check_sharing(
    runner: CommandRunner, sockets: Sequence[ListeningSocket] | None
) -> tuple[list[CheckResult], bool]:
    """Sharing services, and whether Remote Login is on (then SSH is audited)."""
    result = runner([LAUNCHCTL, "print-disabled", "system"])
    disabled = parse_launchctl_disabled(result.stdout) if result is not None and result.ok else None
    listening = {s.port for s in sockets or () if s.protocol == "tcp"}
    results: list[CheckResult] = []
    remote_login = False
    for key, _label, launchd, port, _severity, _how in SHARING_SERVICES:
        spec = SHARING_SPECS[key]
        state = disabled.get(launchd) if disabled is not None else None
        port_open = port in listening
        if state is False or port_open:
            reasons = []
            if state is False:
                reasons.append(f"launchctl: {launchd} enabled")
            if port_open:
                reasons.append(f"TCP port {port} listening")
            results.append(spec.result(FAIL, "on", "; ".join(reasons)))
            remote_login = remote_login or key == "remote-login"
        elif disabled is not None:
            actual = "off" if state is True else "off (default)"
            results.append(spec.result(PASS, actual, f"launchctl print-disabled: {launchd}"))
        elif sockets is not None:
            results.append(spec.result(PASS, "off", f"TCP port {port} not listening"))
        else:
            results.append(spec.skip("launchctl and netstat unavailable"))
    return results, remote_login


# --------------------------------------------------------------------------------------
# Login window and screen lock
# --------------------------------------------------------------------------------------

_LOGINWINDOW_PLIST = _plist_path(LOGINWINDOW_DOMAIN)
GUEST = ControlSpec(
    "mac.accounts.guest",
    "accounts",
    "Guest user disabled",
    "off",
    "MEDIUM",
    _LOGINWINDOW_PLIST,
    "System Settings > Users & Groups > Guest User, or: sudo sysadminctl -guestAccount off",
)
AUTOLOGIN = ControlSpec(
    "mac.accounts.autologin",
    "accounts",
    "Automatic login disabled",
    "off",
    "HIGH",
    _LOGINWINDOW_PLIST,
    "System Settings > Users & Groups > Automatically log in as: Off",
)
SCREEN_LOCK = ControlSpec(
    "mac.screenlock",
    "session",
    "Password required after sleep or screen saver",
    f"immediately or within {MAX_SCREEN_LOCK_DELAY} seconds",
    "MEDIUM",
    SYSADMINCTL,
    "System Settings > Lock Screen > Require password after screen saver begins or "
    "display is turned off: Immediately",
)


def check_login_window(root: Path) -> list[CheckResult]:
    managed = read_plist(root / _plist_path(LOGINWINDOW_DOMAIN, True).lstrip("/")) or {}
    if managed.get("DisableGuestAccount") is True or managed.get("EnableGuestAccount") is False:
        guest = GUEST.result(
            PASS,
            "off (configuration profile)",
            "managed DisableGuestAccount",
            location=_plist_path(LOGINWINDOW_DOMAIN, True),
        )
    else:
        found = preference(root, LOGINWINDOW_DOMAIN, "GuestEnabled")
        if found is None:
            guest = GUEST.result(PASS, "off (default)", "GuestEnabled not set")
        else:
            on = _truthy(found[0])
            guest = GUEST.result(
                FAIL if on else PASS,
                "on" if on else "off",
                f"GuestEnabled={int(on)} in {found[1]}",
                location=found[1],
            )

    found = preference(root, LOGINWINDOW_DOMAIN, "autoLoginUser")
    user = str(found[0]).strip() if found is not None else ""
    if user:
        kcpassword = " (/etc/kcpassword present)" if (root / "etc/kcpassword").exists() else ""
        autologin = AUTOLOGIN.result(
            FAIL,
            f"on (user {user})",
            f"autoLoginUser in {found[1]}{kcpassword}",
            location=found[1],
        )
    else:
        autologin = AUTOLOGIN.result(PASS, "off", "autoLoginUser not set")
    return [guest, autologin]


def parse_screen_lock(text: str) -> int | None:
    """``sysadminctl -screenLock status`` -> delay in seconds (0 = immediate), -1 = off."""
    match = re.search(r"screenLock delay is (immediate|(\d+) seconds?)", text, re.IGNORECASE)
    if match:
        return 0 if match.group(1).lower() == "immediate" else int(match.group(2))
    if re.search(r"screenLock is off", text, re.IGNORECASE):
        return -1
    return None


def check_screen_lock(runner: CommandRunner, limits: Limits = DEFAULT_LIMITS) -> CheckResult:
    spec = replace(
        SCREEN_LOCK, expected=f"immediately or within {limits.screen_lock_max_delay} seconds"
    )
    text = _output(runner([SYSADMINCTL, "-screenLock", "status"]))
    if text is None:
        return spec.skip("sysadminctl not available")
    delay = parse_screen_lock(text)
    evidence = "sysadminctl -screenLock status"
    if delay is None:
        return spec.skip("screen lock state not reported (no console user?)")
    if delay < 0:
        return spec.result(FAIL, "off", evidence)
    actual = "immediately" if delay == 0 else f"after {delay} seconds"
    return spec.result(PASS if delay <= limits.screen_lock_max_delay else FAIL, actual, evidence)


# --------------------------------------------------------------------------------------
# Listening sockets
# --------------------------------------------------------------------------------------


def parse_netstat(text: str) -> list[tuple[str, str, int]]:
    """``netstat -an -p tcp|udp`` -> ``(protocol, address, port)`` of listening sockets.

    TCP rows count in ``LISTEN`` state, UDP rows when unconnected (``*.*`` remote)
    and below the dynamic port range. ``*`` becomes ``0.0.0.0`` (IPv4) or ``::``.
    """
    rows: list[tuple[str, str, int]] = []
    for line in text.splitlines():
        cols = line.split()
        if len(cols) < 5 or not cols[0].startswith(("tcp", "udp")):
            continue
        protocol, family = cols[0][:3], cols[0][3:]
        local, remote = cols[3], cols[4]
        if protocol == "tcp" and (len(cols) < 6 or cols[5] != "LISTEN"):
            continue
        if protocol == "udp" and remote != "*.*":
            continue
        host, sep, port_s = local.rpartition(".")
        if not sep or not port_s.isdigit():
            continue
        port = int(port_s)
        if protocol == "udp" and port >= EPHEMERAL_PORT_START:
            continue
        host = host.split("%", 1)[0]
        if host == "*":
            host = "0.0.0.0" if family == "4" else "::"
        rows.append((protocol, host, port))
    return rows


def parse_lsof(text: str) -> dict[tuple[str, int], str]:
    """``lsof -F pcfPn`` -> ``{(protocol, port): command}`` (alphabetically first owner)."""
    owners: dict[tuple[str, int], str] = {}
    command: str | None = None
    fields: dict[str, str] = {}

    def flush() -> None:
        protocol = fields.get("P", "").lower()
        name = fields.get("n", "")
        if not command or protocol not in {"tcp", "udp"} or not name or "->" in name:
            return
        _host, sep, port_s = name.rpartition(":")
        if sep and port_s.isdigit():
            key = (protocol, int(port_s))
            if key not in owners or command < owners[key]:
                owners[key] = command

    for line in text.splitlines():
        if not line:
            continue
        tag, value = line[0], line[1:]
        if tag in {"p", "f"}:
            flush()
            fields = {}
            if tag == "p":
                command = None
        elif tag == "c":
            command = value
        else:
            fields[tag] = value
    flush()
    return owners


def collect_sockets(runner: CommandRunner) -> list[ListeningSocket] | None:
    """All listening sockets from ``netstat``; owners from ``lsof`` where visible."""
    rows: list[tuple[str, str, int]] = []
    available = False
    for protocol in ("tcp", "udp"):
        result = runner([NETSTAT, "-an", "-p", protocol])
        if result is not None and result.ok:
            available = True
            rows += [row for row in parse_netstat(result.stdout) if row[0] == protocol]
    if not available:
        return None
    lsof = runner([LSOF, "-nP", "+c", "0", "-iTCP", "-sTCP:LISTEN", "-iUDP", "-F", "pcfPn"])
    owners = parse_lsof(lsof.stdout) if lsof is not None else {}
    sockets = {
        ListeningSocket(protocol, host, port, owners.get((protocol, port)))
        for protocol, host, port in rows
    }
    return sorted(sockets, key=lambda s: (s.protocol, s.port, s.address, s.process or ""))


# --------------------------------------------------------------------------------------
# Orchestration
# --------------------------------------------------------------------------------------


def sw_vers(runner: CommandRunner) -> dict[str, str]:
    """``sw_vers`` output as ``{"ProductName": ..., "ProductVersion": ..., ...}``."""
    result = runner([SW_VERS])
    values: dict[str, str] = {}
    if result is not None and result.ok:
        for line in result.stdout.splitlines():
            key, sep, value = line.partition(":")
            if sep:
                values[key.strip()] = value.strip()
    return values


def os_description(values: dict[str, str]) -> tuple[str, str]:
    """``("macOS 15.3.2 (24D81)", "15.3.2")`` from :func:`sw_vers` values."""
    version = values.get("ProductVersion") or platform.mac_ver()[0]
    name = " ".join(
        part
        for part in (
            values.get("ProductName") or "macOS",
            version,
            values.get("ProductVersionExtra"),
        )
        if part
    )
    build = values.get("BuildVersion")
    return (f"{name} ({build})" if build else name), version


def run_macos_audit(
    *,
    runner: CommandRunner = run_command,
    root: Path = Path("/"),
    use_sshd_t: bool = True,
    is_root: bool | None = None,
    limits: Limits = DEFAULT_LIMITS,
) -> HardeningReport:
    """Run every macOS control; never raises on missing tools or files."""
    report = HardeningReport()
    versions = sw_vers(runner)
    report.os_name, report.os_version = os_description(versions)
    report.os_facts = {
        "product_version": report.os_version,
        "build": versions.get("BuildVersion", ""),
        # Rapid Security Response / Background Security Improvement suffix, e.g. "(a)".
        "extra": versions.get("ProductVersionExtra", ""),
    }
    report.checks.append(check_filevault(runner))
    report.checks.append(check_gatekeeper(runner))
    report.checks.append(check_sip(runner))
    report.checks.extend(check_firewall(runner, root))
    report.checks.extend(check_software_update(root))

    sockets = collect_sockets(runner)
    if sockets is None:
        report.notes.append("netstat unavailable: listening sockets not collected")
    else:
        report.sockets = sockets
        report.sockets_available = True

    sharing, remote_login = check_sharing(runner, sockets)
    report.checks.extend(sharing)
    report.checks.extend(check_login_window(root))
    report.checks.append(check_screen_lock(runner, limits))

    if remote_login:
        sshd_config = root / SSHD_CONFIG
        ssh_checks = check_sshd(sshd_config, runner=runner if use_sshd_t else None, limits=limits)
        report.checks.extend(ssh_checks)
        if (
            use_sshd_t
            and sshd_config.is_file()
            and not any(c.evidence.startswith("sshd -T") for c in ssh_checks)
        ):
            report.notes.append(
                "sshd -T unavailable or not permitted (run with sudo for the effective "
                "config); SSH evaluated by static first-match-wins parsing"
            )

    elevated = is_root if is_root is not None else getattr(os, "geteuid", lambda: -1)() == 0
    if not elevated:
        report.notes.append(
            "Not running as root: socket owners are shown for this user's processes only "
            "(run with sudo for full detail)"
        )
    return report
