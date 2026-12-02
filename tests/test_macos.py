"""macOS controls against captured command output and generated plists (generic data)."""

from __future__ import annotations

import os
import plistlib
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from conftest import FakeRunner, ok, write_tree
from deb_sec_audit import macos
from deb_sec_audit._utils import CommandResult
from deb_sec_audit.hardening import FAIL, PASS, SKIP, CheckResult, HardeningReport
from deb_sec_audit.remediate import generate_script

FW = macos.SOCKETFILTERFW

SW_VERS = "ProductName:\t\tmacOS\nProductVersion:\t\t15.3.2\nBuildVersion:\t\t24D81\n"

LAUNCHCTL_ALL_OFF = """\
disabled services = {
\t"com.apple.ftp-proxy" => disabled
\t"com.openssh.sshd" => disabled
\t"com.apple.screensharing" => disabled
\t"com.apple.mdmclient.daemon.runatboot" => disabled
}

login item associations = {
}
"""

#: macOS 10.15 and earlier: "true" means disabled.
LAUNCHCTL_LEGACY = """\
disabled services = {
\t"com.openssh.sshd" => false
\t"com.apple.screensharing" => true
}
"""

NETSTAT_TCP = """\
Active Internet connections (including servers)
Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)
tcp4       0      0  192.0.2.20.50001       198.51.100.7.443       ESTABLISHED
tcp6       0      0  *.5000                 *.*                    LISTEN
tcp4       0      0  *.5000                 *.*                    LISTEN
tcp4       0      0  127.0.0.1.631          *.*                    LISTEN
tcp6       0      0  ::1.631                *.*                    LISTEN
tcp6       0      0  fe80::1%lo0.8021       *.*                    LISTEN
"""

NETSTAT_UDP = """\
Active Internet connections (including servers)
Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)
udp4       0      0  *.5353                 *.*
udp6       0      0  *.5353                 *.*
udp4       0      0  192.0.2.20.123         *.*
udp4       0      0  192.0.2.20.60000       198.51.100.53.53
udp4       0      0  *.61000                *.*
"""

SSH_LISTENER = "tcp46      0      0  *.22                   *.*                    LISTEN\n"

LSOF = """\
p1
claunchd
f10
PTCP
n*:22
p321
cmDNSResponder
f5
PUDP
n*:5353
f6
PUDP
n*:5353
p600
cControlCenter
f12
PTCP
n*:5000
p700
cchronod
f4
PUDP
n192.0.2.20:60000->198.51.100.53:53
"""

EXPECTED_CONTROLS = {
    "mac.filevault",
    "mac.gatekeeper",
    "mac.sip",
    "mac.firewall",
    "mac.firewall.stealth",
    "mac.updates.check",
    "mac.updates.download",
    "mac.updates.security",
    "mac.updates.macos",
    "mac.sharing.remote-login",
    "mac.sharing.screen-sharing",
    "mac.sharing.file-sharing",
    "mac.sharing.remote-apple-events",
    "mac.accounts.guest",
    "mac.accounts.autologin",
    "mac.screenlock",
}


def stderr(text: str) -> CommandResult:
    return CommandResult(0, "", text)


def responses(**overrides: CommandResult | None) -> dict[tuple[str, ...], CommandResult | None]:
    """Command output of a hardened Mac; keyword overrides use short names."""
    base: dict[str, tuple[tuple[str, ...], CommandResult | None]] = {
        "sw_vers": ((macos.SW_VERS,), ok(SW_VERS)),
        "fdesetup": ((macos.FDESETUP, "status"), ok("FileVault is On.\n")),
        "spctl": ((macos.SPCTL, "--status"), ok("assessments enabled\n")),
        "csrutil": (
            (macos.CSRUTIL, "status"),
            ok("System Integrity Protection status: enabled.\n"),
        ),
        "globalstate": ((FW, "--getglobalstate"), ok("Firewall is enabled. (State = 1)\n")),
        "stealth": ((FW, "--getstealthmode"), ok("Firewall stealth mode is on\n")),
        "launchctl": ((macos.LAUNCHCTL, "print-disabled", "system"), ok(LAUNCHCTL_ALL_OFF)),
        "screenlock": (
            (macos.SYSADMINCTL, "-screenLock", "status"),
            stderr(
                "2026-12-01 10:00:00.000 sysadminctl[1234:5678] screenLock delay is immediate\n"
            ),
        ),
        "netstat_tcp": ((macos.NETSTAT, "-an", "-p", "tcp"), ok(NETSTAT_TCP)),
        "netstat_udp": ((macos.NETSTAT, "-an", "-p", "udp"), ok(NETSTAT_UDP)),
        "lsof": ((macos.LSOF,), ok(LSOF)),
    }
    table = dict(base.values())
    for name, result in overrides.items():
        table[base[name][0]] = result
    return table


def write_plist(root: Path, rel: str, data: dict[str, Any], fmt: Any = plistlib.FMT_XML) -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(plistlib.dumps(data, fmt=fmt))


def hardened_root(root: Path) -> Path:
    write_plist(
        root,
        "Library/Preferences/com.apple.SoftwareUpdate.plist",
        {
            "AutomaticCheckEnabled": True,
            "AutomaticDownload": 1,
            "CriticalUpdateInstall": True,
            "ConfigDataInstall": True,
            "AutomaticallyInstallMacOSUpdates": True,
        },
        plistlib.FMT_BINARY,
    )
    write_plist(root, "Library/Preferences/com.apple.loginwindow.plist", {"GuestEnabled": False})
    return root


def audit(
    root: Path, *, is_root: bool = True, **overrides: CommandResult | None
) -> HardeningReport:
    return macos.run_macos_audit(
        runner=FakeRunner(responses(**overrides)), root=root, use_sshd_t=False, is_root=is_root
    )


def check(report: HardeningReport, control_id: str) -> CheckResult:
    return next(c for c in report.checks if c.control_id == control_id)


# --------------------------------------------------------------------------------------
# Whole report
# --------------------------------------------------------------------------------------


def test_hardened_mac_passes_every_control(tmp_path: Path) -> None:
    report = audit(hardened_root(tmp_path))
    assert {c.control_id for c in report.checks} == EXPECTED_CONTROLS
    assert [c.control_id for c in report.checks if c.status != PASS] == []
    assert report.score == 100.0
    assert (report.os_name, report.os_version) == ("macOS 15.3.2 (24D81)", "15.3.2")
    assert report.notes == []
    assert report.sockets_available


def test_missing_tools_skip_and_never_raise(tmp_path: Path) -> None:
    report = macos.run_macos_audit(runner=FakeRunner({}), root=tmp_path, is_root=False)
    statuses = {c.control_id: c.status for c in report.checks}
    assert statuses["mac.filevault"] == SKIP
    assert statuses["mac.sharing.remote-login"] == SKIP
    # Absent plists mean macOS defaults: everything on except automatic macOS installs.
    assert statuses["mac.updates.check"] == PASS
    assert statuses["mac.updates.macos"] == FAIL
    assert any("netstat unavailable" in n for n in report.notes)
    assert any("Not running as root" in n for n in report.notes)


# --------------------------------------------------------------------------------------
# FileVault, Gatekeeper, SIP
# --------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("output", "status", "actual"),
    [
        ("FileVault is On.\n", PASS, "on"),
        ("FileVault is Off.\n", FAIL, "off"),
        ("FileVault is Off, but will be enabled after the next restart.\n", FAIL, "off"),
        ("Encryption in progress: Percent completed = 45.2\n", FAIL, "encryption in progress"),
        ("Decryption in progress: Percent completed = 10.0\n", FAIL, "decryption in progress"),
        ("something unexpected\n", SKIP, None),
    ],
)
def test_filevault(tmp_path: Path, output: str, status: str, actual: str | None) -> None:
    result = check(audit(hardened_root(tmp_path), fdesetup=ok(output)), "mac.filevault")
    assert (result.status, result.actual) == (status, actual)


def test_gatekeeper_and_sip(tmp_path: Path) -> None:
    root = hardened_root(tmp_path)
    assert check(audit(root, spctl=ok("assessments disabled\n")), "mac.gatekeeper").status == FAIL
    disabled = audit(root, csrutil=ok("System Integrity Protection status: disabled.\n"))
    assert check(disabled, "mac.sip").actual == "disabled"
    custom = audit(
        root,
        csrutil=ok(
            "System Integrity Protection status: unknown (Custom Configuration).\n\n"
            "Configuration:\n\tKext Signing: disabled\n"
        ),
    )
    assert check(custom, "mac.sip").actual == "custom configuration (partly disabled)"


# --------------------------------------------------------------------------------------
# Firewall
# --------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "state"),
    [
        ("Firewall is enabled. (State = 1)", 1),
        ("Firewall is disabled. (State = 0)", 0),
        ("Firewall is blocking all non-essential incoming connections. (State = 2)", 2),
        ("Firewall is enabled.", 1),
        ("garbage", None),
    ],
)
def test_parse_firewall_state(text: str, state: int | None) -> None:
    assert macos.parse_firewall_state(text) == state


@pytest.mark.parametrize(
    ("text", "on"),
    [
        ("Firewall stealth mode is on", True),
        ("Firewall stealth mode is off", False),
        ("Stealth mode enabled", True),
        ("Stealth mode disabled", False),
        ("", None),
    ],
)
def test_parse_stealth_mode(text: str, on: bool | None) -> None:
    assert macos.parse_stealth_mode(text) is on


def test_firewall_off_and_plist_fallback(tmp_path: Path) -> None:
    root = hardened_root(tmp_path)
    off = audit(root, globalstate=ok("Firewall is disabled. (State = 0)\n"))
    assert check(off, "mac.firewall").status == FAIL
    write_plist(
        root, "Library/Preferences/com.apple.alf.plist", {"globalstate": 2, "stealthenabled": 0}
    )
    fallback = audit(root, globalstate=None, stealth=None)
    firewall = check(fallback, "mac.firewall")
    assert firewall.status == PASS and firewall.evidence.endswith("globalstate")
    assert check(fallback, "mac.firewall.stealth").status == FAIL


# --------------------------------------------------------------------------------------
# Software Update
# --------------------------------------------------------------------------------------


def test_software_update_defaults_when_unset(tmp_path: Path) -> None:
    report = audit(tmp_path)
    assert check(report, "mac.updates.check").actual == "AutomaticCheckEnabled=1 (default)"
    security = check(report, "mac.updates.security")
    assert security.status == PASS and security.evidence == "not set: macOS default"
    install = check(report, "mac.updates.macos")
    assert install.status == FAIL and install.severity == "MEDIUM"


def test_configuration_profile_overrides_local_preferences(tmp_path: Path) -> None:
    root = hardened_root(tmp_path)
    managed = "Library/Managed Preferences/com.apple.SoftwareUpdate.plist"
    write_plist(root, managed, {"CriticalUpdateInstall": False})
    result = check(audit(root), "mac.updates.security")
    assert result.status == FAIL
    assert result.actual == "CriticalUpdateInstall=0, ConfigDataInstall=1"
    assert result.location == "/" + managed


# --------------------------------------------------------------------------------------
# Sharing, SSH
# --------------------------------------------------------------------------------------


def test_parse_launchctl_disabled_both_formats() -> None:
    assert macos.parse_launchctl_disabled(LAUNCHCTL_ALL_OFF)["com.openssh.sshd"] is True
    legacy = macos.parse_launchctl_disabled(LAUNCHCTL_LEGACY)
    assert legacy == {"com.openssh.sshd": False, "com.apple.screensharing": True}


def test_remote_login_on_adds_ssh_controls(tmp_path: Path) -> None:
    root = hardened_root(tmp_path)
    write_tree(root, {"etc/ssh/sshd_config": "PermitRootLogin yes\nPasswordAuthentication no\n"})
    report = audit(
        root,
        launchctl=ok(LAUNCHCTL_LEGACY),
        netstat_tcp=ok(NETSTAT_TCP + SSH_LISTENER),
    )
    remote = check(report, "mac.sharing.remote-login")
    assert remote.status == FAIL
    assert remote.evidence == "launchctl: com.openssh.sshd enabled; TCP port 22 listening"
    assert check(report, "mac.sharing.screen-sharing").actual == "off"
    assert check(report, "ssh.PermitRootLogin").status == FAIL
    assert check(report, "ssh.PasswordAuthentication").status == PASS
    ssh_socket = next(s for s in report.sockets if s.port == 22)
    assert (ssh_socket.address, ssh_socket.process) == ("::", "launchd")


def test_remote_login_detected_from_port_without_launchctl(tmp_path: Path) -> None:
    report = audit(
        hardened_root(tmp_path), launchctl=None, netstat_tcp=ok(NETSTAT_TCP + SSH_LISTENER)
    )
    assert check(report, "mac.sharing.remote-login").evidence == "TCP port 22 listening"
    assert check(report, "mac.sharing.file-sharing").evidence == "TCP port 445 not listening"
    assert any(c.control_id.startswith("ssh.") for c in report.checks)  # sshd_config absent: SKIP


def test_remote_login_off_means_no_ssh_controls(tmp_path: Path) -> None:
    report = audit(hardened_root(tmp_path))
    assert not any(c.control_id.startswith("ssh.") for c in report.checks)
    assert check(report, "mac.sharing.remote-login").actual == "off"
    assert check(report, "mac.sharing.file-sharing").actual == "off (default)"


# --------------------------------------------------------------------------------------
# Login window and screen lock
# --------------------------------------------------------------------------------------


def test_guest_and_automatic_login(tmp_path: Path) -> None:
    root = hardened_root(tmp_path)
    write_plist(
        root,
        "Library/Preferences/com.apple.loginwindow.plist",
        {"GuestEnabled": True, "autoLoginUser": "demo"},
    )
    write_tree(root, {"etc/kcpassword": "x"})
    report = audit(root)
    assert check(report, "mac.accounts.guest").status == FAIL
    autologin = check(report, "mac.accounts.autologin")
    assert autologin.actual == "on (user demo)" and "kcpassword present" in autologin.evidence

    write_plist(
        root,
        "Library/Managed Preferences/com.apple.loginwindow.plist",
        {"DisableGuestAccount": True},
    )
    assert check(audit(root), "mac.accounts.guest").actual == "off (configuration profile)"


@pytest.mark.parametrize(
    ("text", "delay"),
    [
        ("screenLock delay is immediate", 0),
        ("2026-12-01 sysadminctl[1:2] screenLock delay is 5 seconds", 5),
        ("screenLock delay is 300 seconds", 300),
        ("screenLock is off", -1),
        ("Unknown user", None),
    ],
)
def test_parse_screen_lock(text: str, delay: int | None) -> None:
    assert macos.parse_screen_lock(text) == delay


def test_screen_lock_findings(tmp_path: Path) -> None:
    root = hardened_root(tmp_path)
    slow = audit(root, screenlock=stderr("screenLock delay is 300 seconds\n"))
    assert check(slow, "mac.screenlock").actual == "after 300 seconds"
    assert (
        check(audit(root, screenlock=stderr("screenLock is off\n")), "mac.screenlock").status
        == FAIL
    )
    unknown = audit(root, screenlock=stderr("no console user\n"))
    assert check(unknown, "mac.screenlock").status == SKIP


# --------------------------------------------------------------------------------------
# Sockets
# --------------------------------------------------------------------------------------


def test_parse_netstat() -> None:
    assert macos.parse_netstat(NETSTAT_TCP + SSH_LISTENER) == [
        ("tcp", "::", 5000),
        ("tcp", "0.0.0.0", 5000),
        ("tcp", "127.0.0.1", 631),
        ("tcp", "::1", 631),
        ("tcp", "fe80::1", 8021),
        ("tcp", "::", 22),
    ]
    assert macos.parse_netstat(NETSTAT_UDP) == [
        ("udp", "0.0.0.0", 5353),
        ("udp", "::", 5353),
        ("udp", "192.0.2.20", 123),
    ]  # connected and dynamic-range UDP sockets are dropped


def test_parse_lsof_field_output() -> None:
    assert macos.parse_lsof(LSOF) == {
        ("tcp", 22): "launchd",
        ("udp", 5353): "mDNSResponder",
        ("tcp", 5000): "ControlCenter",
    }


def test_sockets_merge_owners_and_tolerate_missing_lsof(tmp_path: Path) -> None:
    report = audit(hardened_root(tmp_path), lsof=None)
    assert [s.key for s in report.sockets][:3] == [
        "tcp/127.0.0.1:631",
        "tcp/[::1]:631",
        "tcp/0.0.0.0:5000",
    ]
    assert all(s.process is None for s in report.sockets)
    owned = audit(hardened_root(tmp_path))
    assert {s.process for s in owned.sockets if s.port == 5353} == {"mDNSResponder"}


@pytest.mark.skipif(sys.platform != "darwin", reason="needs macOS")
def test_live_audit_on_this_mac() -> None:
    report = macos.run_macos_audit()
    assert {c.control_id for c in report.checks} >= EXPECTED_CONTROLS
    assert report.os_name.startswith("macOS")
    evaluated = [c for c in report.checks if c.status != SKIP]
    assert len(evaluated) >= 12, [(c.control_id, c.evidence) for c in report.checks]


# --------------------------------------------------------------------------------------
# Remediation (bash 3.2 compatible)
# --------------------------------------------------------------------------------------


def failing_mac(root: Path) -> HardeningReport:
    write_plist(
        root,
        "Library/Preferences/com.apple.SoftwareUpdate.plist",
        {"AutomaticCheckEnabled": False, "CriticalUpdateInstall": False},
    )
    write_plist(
        root,
        "Library/Preferences/com.apple.loginwindow.plist",
        {"GuestEnabled": True, "autoLoginUser": "demo"},
    )
    write_tree(root, {"etc/ssh/sshd_config": "PermitRootLogin yes\n"})
    return audit(
        root,
        fdesetup=ok("FileVault is Off.\n"),
        spctl=ok("assessments disabled\n"),
        csrutil=ok("System Integrity Protection status: disabled.\n"),
        globalstate=ok("Firewall is disabled. (State = 0)\n"),
        stealth=ok("Firewall stealth mode is off\n"),
        launchctl=ok(LAUNCHCTL_LEGACY),
        screenlock=stderr("screenLock is off\n"),
    )


def test_macos_script_fixes_safe_settings_and_lists_the_rest(tmp_path: Path) -> None:
    script = generate_script(failing_mac(tmp_path).checks, system="darwin")
    for expected in (
        f"run {FW} --setglobalstate on",
        f"run {FW} --setstealthmode on",
        "run spctl --global-enable 2>/dev/null || run spctl --master-enable",
        "run defaults write /Library/Preferences/com.apple.SoftwareUpdate "
        "AutomaticCheckEnabled -bool true",
        "CriticalUpdateInstall -bool true",
        "ConfigDataInstall -bool true",
        "AutomaticallyInstallMacOSUpdates -bool true",
        "run defaults write /Library/Preferences/com.apple.loginwindow GuestEnabled -bool false",
        "run defaults delete /Library/Preferences/com.apple.loginwindow autoLoginUser",
        "run rm -f /etc/kcpassword",
        "backup /Library/Preferences/com.apple.SoftwareUpdate.plist",
        "PermitRootLogin no",
    ):
        assert expected in script, expected
    assert "systemctl" not in script and "sed -i" not in script  # no GNU/systemd-isms
    manual = script.split("# Manual review required", 1)[1]
    for control_id in ("mac.filevault", "mac.sip", "mac.screenlock", "mac.sharing.remote-login"):
        assert f"[{control_id}]" in manual
    assert "[mac.firewall]" not in manual and "[ssh.PermitRootLogin]" not in manual
    assert script == generate_script(failing_mac(tmp_path).checks, system="darwin")


def test_profile_managed_settings_are_left_to_the_profile(tmp_path: Path) -> None:
    root = hardened_root(tmp_path)
    write_plist(
        root,
        "Library/Managed Preferences/com.apple.SoftwareUpdate.plist",
        {"AutomaticDownload": False},
    )
    script = generate_script(audit(root).checks, system="darwin")
    assert (
        "run defaults write /Library/Preferences/com.apple.SoftwareUpdate AutomaticDownload"
        not in script
    )
    assert "[mac.updates.download]" in script.split("# Manual review required", 1)[1]


def _bash() -> str | None:
    if sys.platform == "win32":  # avoid the WSL launcher in System32
        git_bash = Path(
            os.environ.get("PROGRAMFILES", r"C:\Program Files"), "Git", "bin", "bash.exe"
        )
        return str(git_bash) if git_bash.exists() else None
    if sys.platform == "darwin":
        return "/bin/bash"  # bash 3.2, as shipped with macOS
    return shutil.which("bash")


@pytest.mark.skipif(_bash() is None, reason="bash not available")
def test_macos_script_is_valid_bash_and_dry_runs(tmp_path: Path) -> None:
    script = generate_script(failing_mac(tmp_path / "root").checks, system="darwin")
    bash = _bash()
    assert bash is not None
    syntax = subprocess.run(
        [bash, "-n"], input=script, capture_output=True, text=True, timeout=60, check=False
    )
    assert syntax.returncode == 0, syntax.stderr
    dry = subprocess.run(
        [bash, "-s"], input=script, capture_output=True, text=True, timeout=60, check=False
    )
    assert dry.returncode == 0, dry.stdout + dry.stderr
    assert "DRY-RUN mode" in dry.stdout
    assert f"dry-run: {FW} --setglobalstate on" in dry.stdout
