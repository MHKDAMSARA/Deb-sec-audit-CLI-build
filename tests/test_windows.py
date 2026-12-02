"""Windows controls: evaluated from collected facts (generic, synthetic fixtures).

The fact layout mirrors what ``windows.COLLECTOR_SCRIPT`` prints, including PowerShell's
habit of unrolling one-element arrays into a bare object.
"""

from __future__ import annotations

import copy
import json
import shutil
import subprocess
import sys
from datetime import date
from pathlib import Path
from typing import Any

import pytest

from conftest import FakeRunner, ok
from deb_sec_audit import windows as win
from deb_sec_audit._utils import CommandResult
from deb_sec_audit.hardening import FAIL, PASS, SKIP, CheckResult, HardeningReport
from deb_sec_audit.remediate import generate_script, write_script
from deb_sec_audit.remediate_windows import generate_powershell_script

TODAY = date(2026, 12, 1)

NET_ACCOUNTS = """\
Force user logoff how long after time expires?:       Never
Minimum password age (days):                          1
Maximum password age (days):                          60
Minimum password length:                              14
Length of password history maintained:                24
Lockout threshold:                                    5
Lockout duration (minutes):                           15
Lockout observation window (minutes):                 15
Computer role:                                        WORKSTATION
The command completed successfully.
"""

#: Same layout in another display language: labels differ, line order does not.
NET_ACCOUNTS_LOCALIZED = """\
Abmeldung erzwingen nach Ablauf der Anmeldezeit?:     Nie
Minimales Kennwortalter (Tage):                       0
Maximales Kennwortalter (Tage):                       42
Minimale Kennwortlaenge:                              8
Kennwortchronik:                                      Keine
Sperrschwelle:                                        Nie
Sperrdauer (Minuten):                                 10
Zuruecksetzungsdauer des Sperrzaehlers (Minuten):     10
Computerrolle:                                        ARBEITSSTATION
Der Befehl wurde erfolgreich ausgefuehrt.
"""

EXPECTED_CONTROLS = {
    "win.firewall.domain",
    "win.firewall.private",
    "win.firewall.public",
    "win.antivirus.realtime",
    "win.antivirus.signatures",
    "win.defender.tamper-protection",
    "win.bitlocker.system",
    "win.secureboot",
    "win.memory-integrity",
    "win.updates.auto",
    "win.updates.recent",
    "win.smb1.server",
    "win.smb1.client",
    "win.rdp.nla",
    "win.uac.enabled",
    "win.uac.admin-prompt",
    "win.uac.secure-desktop",
    "win.lsa.protection",
    "win.credentials.wdigest",
    "win.accounts.guest",
    "win.accounts.administrator",
    "win.password.min-length",
    "win.lockout.threshold",
}

_HARDENED: dict[str, Any] = {
    "schema": 1,
    "errors": [],
    "os": {
        "caption": "Microsoft Windows 11 Pro",
        "version": "10.0.26100",
        "build": "26100",
        "product_type": 1,
        "display_version": "24H2",
        "ubr": 2605,
    },
    "is_admin": True,
    "firewall": [
        {"name": name, "enabled": "True", "inbound": "Block", "store": "ActiveStore"}
        for name in ("Domain", "Private", "Public")
    ],
    "firewall_service": "Running",
    "firewall_reg": [
        {"name": name, "local": 1, "policy": None} for name in ("Domain", "Private", "Public")
    ],
    "defender": {
        "realtime": True,
        "antivirus": True,
        "service": True,
        "signature_age": 0,
        "signature_version": "1.400.0.0",
        "mode": "Normal",
        "tamper": True,
    },
    # One product: PowerShell prints a bare object rather than a one-element array.
    "av_products": {"name": "Windows Defender", "state": 397568},
    "bitlocker": {
        "protection": "On",
        "status": "FullyEncrypted",
        "percent": 100.0,
        "method": "XtsAes128",
    },
    "bitlocker_shell": 1,
    "secure_boot": {"enabled": 1, "firmware": "UEFI", "cmdlet": "True"},
    "device_guard": {"vbs": 2, "running": [2]},
    "updates": {
        "no_auto_update": None,
        "au_options": None,
        "service_start": "Manual",
        "paused_until": None,
        "quality_paused_until": None,
        "hotfix_count": 6,
        "latest_hotfix": "2026-11-20",
        "latest_hotfix_id": "KB5000001",
    },
    "smb": {
        "server_smb1": False,
        "server_reg": None,
        "client_present": False,
        "client_start": None,
    },
    "rdp": {"deny": 1, "deny_policy": None, "nla": 1, "nla_policy": None},
    "security": {
        "enable_lua": 1,
        "consent_admin": 5,
        "secure_desktop": 1,
        "run_as_ppl": 2,
        "run_as_ppl_boot": 2,
        "wdigest": None,
    },
    "accounts": [
        {"rid": 500, "name": "Administrator", "disabled": True},
        {"rid": 501, "name": "Guest", "disabled": True},
    ],
    "net_accounts": NET_ACCOUNTS,
    "sockets": [
        {
            "proto": "tcp",
            "address": "0.0.0.0",
            "port": 135,
            "pid": 1000,
            "process": "svchost",
            "services": "RpcEptMapper,RpcSs",
        },
        {
            "proto": "tcp",
            "address": "::",
            "port": 445,
            "pid": 4,
            "process": "System",
            "services": "",
        },
        {
            "proto": "tcp",
            "address": "127.0.0.1",
            "port": 8080,
            "pid": 2000,
            "process": "devserver",
            "services": "",
        },
        {
            "proto": "udp",
            "address": "192.0.2.10",
            "port": 137,
            "pid": 4,
            "process": "System",
            "services": "",
        },
        {
            "proto": "udp",
            "address": "0.0.0.0",
            "port": 5353,
            "pid": 1100,
            "process": "svchost",
            "services": "Dnscache",
        },
        {
            "proto": "udp",
            "address": "0.0.0.0",
            "port": 51234,
            "pid": 3000,
            "process": "client",
            "services": "",
        },
        {
            "proto": "tcp",
            "address": "fe80::1%12",
            "port": 5357,
            "pid": 4,
            "process": "System",
            "services": "",
        },
    ],
}


def windows_facts(**overrides: Any) -> dict[str, Any]:
    """A fully hardened Windows 11 host; ``overrides`` replace whole facts."""
    facts = copy.deepcopy(_HARDENED)
    facts.update(copy.deepcopy(overrides))
    return facts


def evaluate(**overrides: Any) -> HardeningReport:
    return win.evaluate_windows(windows_facts(**overrides), today=TODAY)


def check(report: HardeningReport, control_id: str) -> CheckResult:
    return next(c for c in report.checks if c.control_id == control_id)


def merged(name: str, **values: Any) -> dict[str, Any]:
    fact = copy.deepcopy(_HARDENED[name])
    fact.update(values)
    return fact


# --------------------------------------------------------------------------------------
# Whole report
# --------------------------------------------------------------------------------------


def test_hardened_host_passes_every_control() -> None:
    report = evaluate()
    assert {c.control_id for c in report.checks} == EXPECTED_CONTROLS
    assert [c.control_id for c in report.checks if c.status != PASS] == []
    assert report.score == 100.0
    assert report.os_name == "Windows 11 Pro 24H2 (build 26100.2605)"
    assert report.os_version == "10.0.26100.2605"
    assert all(c.location.startswith("HKLM\\") for c in report.checks)
    assert report.notes == []


def test_evaluation_is_deterministic() -> None:
    first = [c.to_dict() for c in evaluate().checks]
    assert first == [c.to_dict() for c in evaluate().checks]


def test_no_facts_skips_everything() -> None:
    report = win.evaluate_windows({}, today=TODAY)
    assert {c.control_id for c in report.checks} == EXPECTED_CONTROLS
    assert {c.status for c in report.checks} == {SKIP}
    assert report.score is None


def test_errors_become_notes_except_routine_ones() -> None:
    report = evaluate(
        errors=["bitlocker: Access denied ", "smb: The term was not recognized"],
        is_admin=False,
    )
    assert any("Not running as Administrator" in n for n in report.notes)
    assert any(n.startswith("Windows fact 'smb' unavailable") for n in report.notes)
    assert not any("'bitlocker'" in n for n in report.notes)


# --------------------------------------------------------------------------------------
# Firewall
# --------------------------------------------------------------------------------------


def test_firewall_profile_off_or_allowing_inbound_fails() -> None:
    profiles = copy.deepcopy(_HARDENED["firewall"])
    profiles[1]["enabled"] = "False"
    profiles[2]["inbound"] = "Allow"
    report = evaluate(firewall=profiles)
    assert check(report, "win.firewall.domain").status == PASS
    assert check(report, "win.firewall.private").actual == "off"
    public = check(report, "win.firewall.public")
    assert public.status == FAIL and "allowed by default" in str(public.actual)


def test_firewall_not_configured_means_windows_default_on() -> None:
    profiles = [
        dict(p, enabled="NotConfigured", inbound="NotConfigured") for p in _HARDENED["firewall"]
    ]
    result = check(evaluate(firewall=profiles), "win.firewall.public")
    assert result.status == PASS and "default" in str(result.actual)


def test_stopped_firewall_service_fails_every_profile() -> None:
    report = evaluate(firewall_service="Stopped")
    for name in ("domain", "private", "public"):
        result = check(report, f"win.firewall.{name}")
        assert result.status == FAIL and "MpsSvc stopped" in str(result.actual)


def test_firewall_registry_fallback_prefers_group_policy() -> None:
    registry = [
        {"name": "Domain", "local": 1, "policy": None},
        {"name": "Private", "local": 1, "policy": 0},
        {"name": "Public", "local": None, "policy": None},
    ]
    report = evaluate(firewall=None, firewall_reg=registry)
    assert check(report, "win.firewall.domain").status == PASS
    private = check(report, "win.firewall.private")
    assert private.status == FAIL and "Group Policy" in private.evidence
    assert private.location == win.FIREWALL_POLICY_KEY + "\\PrivateProfile"
    assert check(report, "win.firewall.public").status == SKIP


# --------------------------------------------------------------------------------------
# Antivirus
# --------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("state", "enabled", "current"),
    [
        (397568, True, True),
        (393472, False, True),
        (397584, True, False),
        (266240, True, True),
        (262144, False, True),
    ],
)
def test_security_center_product_state_decoding(state: int, enabled: bool, current: bool) -> None:
    assert win.av_product_enabled(state) is enabled
    assert win.av_definitions_current(state) is current


def test_defender_real_time_off_fails() -> None:
    report = evaluate(defender=merged("defender", realtime=False))
    result = check(report, "win.antivirus.realtime")
    assert result.status == FAIL and result.severity == "HIGH"


def test_third_party_antivirus_counts_and_defender_tamper_is_not_applicable() -> None:
    report = evaluate(
        defender=merged("defender", realtime=False, mode="Passive Mode"),
        av_products=[
            {"name": "Windows Defender", "state": 393472},
            {"name": "Example Antivirus", "state": 266256},  # on, definitions out of date
        ],
    )
    realtime = check(report, "win.antivirus.realtime")
    assert realtime.status == PASS and realtime.actual == "Example Antivirus: on"
    signatures = check(report, "win.antivirus.signatures")
    assert signatures.status == FAIL and "out of date" in str(signatures.actual)
    assert check(report, "win.defender.tamper-protection").status == SKIP


@pytest.mark.parametrize(("age", "status"), [(7, PASS), (8, FAIL), (65535, FAIL)])
def test_signature_age_limit(age: int, status: str) -> None:
    result = check(
        evaluate(defender=merged("defender", signature_age=age)), "win.antivirus.signatures"
    )
    assert result.status == status
    if age == 65535:
        assert result.actual == "never updated"


def test_tamper_protection_off_fails() -> None:
    result = check(
        evaluate(defender=merged("defender", tamper=False)), "win.defender.tamper-protection"
    )
    assert result.status == FAIL


def test_antivirus_unknown_skips() -> None:
    report = evaluate(defender=None, av_products=None)
    assert check(report, "win.antivirus.realtime").status == SKIP
    assert check(report, "win.antivirus.signatures").status == SKIP


# --------------------------------------------------------------------------------------
# BitLocker, Secure Boot, memory integrity
# --------------------------------------------------------------------------------------


def test_bitlocker_from_cmdlet_when_elevated() -> None:
    passed = check(evaluate(), "win.bitlocker.system")
    assert passed.status == PASS and passed.evidence == "Get-BitLockerVolume"
    off = merged("bitlocker", protection="Off", status="FullyDecrypted", percent=0.0)
    failed = check(evaluate(bitlocker=off), "win.bitlocker.system")
    assert (
        failed.status == FAIL and failed.actual == "protection off (FullyDecrypted, 0% encrypted)"
    )


@pytest.mark.parametrize(
    ("value", "status"),
    [(1, PASS), (6, PASS), (0, FAIL), (2, FAIL), (3, FAIL), (5, FAIL), (8, FAIL), (None, SKIP)],
)
def test_bitlocker_shell_fallback_without_elevation(value: int | None, status: str) -> None:
    result = check(evaluate(bitlocker=None, bitlocker_shell=value), "win.bitlocker.system")
    assert result.status == status
    if value is not None:
        assert result.evidence.endswith(f"BitLockerProtection={value}")


@pytest.mark.parametrize(
    ("fact", "status", "actual"),
    [
        ({"enabled": 0, "firmware": "UEFI", "cmdlet": "False"}, FAIL, "off"),
        (
            {"enabled": None, "firmware": "Legacy", "cmdlet": "PlatformNotSupportedException"},
            FAIL,
            "legacy BIOS boot (Secure Boot unavailable)",
        ),
        ({"enabled": None, "firmware": "UEFI", "cmdlet": "True"}, PASS, "on"),
        ({"enabled": None, "firmware": "", "cmdlet": "UnauthorizedAccessException"}, SKIP, None),
    ],
)
def test_secure_boot(fact: dict[str, Any], status: str, actual: str | None) -> None:
    result = check(evaluate(secure_boot=fact), "win.secureboot")
    assert (result.status, result.actual) == (status, actual)


def test_memory_integrity() -> None:
    off = check(evaluate(device_guard={"vbs": 0, "running": []}), "win.memory-integrity")
    assert off.status == FAIL and off.actual == "off (VBS off)"
    unrolled = check(evaluate(device_guard={"vbs": 2, "running": 2}), "win.memory-integrity")
    assert unrolled.status == PASS
    assert check(evaluate(device_guard=None), "win.memory-integrity").status == SKIP


# --------------------------------------------------------------------------------------
# Windows Update
# --------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("values", "reason"),
    [
        ({"no_auto_update": 1}, "disabled by policy (NoAutoUpdate=1)"),
        ({"au_options": 2}, "policy only notifies (AUOptions=2)"),
        ({"service_start": "Disabled"}, "Windows Update service disabled"),
        ({"paused_until": "2026-12-20T09:00:00Z"}, "updates paused until 2026-12-20"),
    ],
)
def test_automatic_updates_failures(values: dict[str, Any], reason: str) -> None:
    result = check(evaluate(updates=merged("updates", **values)), "win.updates.auto")
    assert result.status == FAIL and reason in str(result.actual)


def test_automatic_updates_pass_cases() -> None:
    expired_pause = merged("updates", paused_until="2026-11-01T09:00:00Z")
    assert check(evaluate(updates=expired_pause), "win.updates.auto").status == PASS
    scheduled = check(evaluate(updates=merged("updates", au_options=4)), "win.updates.auto")
    assert scheduled.actual == "automatic (auto download and scheduled install)"
    assert check(evaluate(), "win.updates.auto").actual == "automatic (Windows default)"


@pytest.mark.parametrize(
    ("installed", "status"), [("2026-10-17", PASS), ("2026-10-16", FAIL), ("2027-01-05", PASS)]
)
def test_recent_update_within_45_days(installed: str, status: str) -> None:
    result = check(
        evaluate(updates=merged("updates", latest_hotfix=installed)), "win.updates.recent"
    )
    assert result.status == status
    assert result.evidence == "Get-HotFix (6 updates); OS build 26100.2605"


def test_recent_update_unknown_skips() -> None:
    result = check(evaluate(updates=merged("updates", latest_hotfix=None)), "win.updates.recent")
    assert result.status == SKIP


# --------------------------------------------------------------------------------------
# SMBv1, RDP, UAC, LSA, WDigest
# --------------------------------------------------------------------------------------


def test_smb1() -> None:
    report = evaluate(
        smb={"server_smb1": True, "server_reg": None, "client_present": True, "client_start": 2}
    )
    assert check(report, "win.smb1.server").status == FAIL
    assert check(report, "win.smb1.client").actual == "enabled"
    fallback = evaluate(
        smb={"server_smb1": None, "server_reg": 0, "client_present": True, "client_start": 4}
    )
    assert check(fallback, "win.smb1.server").status == PASS
    assert check(fallback, "win.smb1.client").status == PASS


def test_rdp_without_nla_fails_and_policy_wins() -> None:
    open_rdp = check(
        evaluate(rdp={"deny": 0, "deny_policy": None, "nla": 0, "nla_policy": None}), "win.rdp.nla"
    )
    assert open_rdp.status == FAIL and open_rdp.location == win.RDP_TCP_KEY
    policy = check(
        evaluate(rdp={"deny": 0, "deny_policy": None, "nla": 0, "nla_policy": 1}), "win.rdp.nla"
    )
    assert policy.status == PASS and policy.location == win.TS_POLICY_KEY
    disabled = check(
        evaluate(rdp={"deny": 0, "deny_policy": 1, "nla": 0, "nla_policy": None}), "win.rdp.nla"
    )
    assert disabled.actual == "Remote Desktop off"


def test_uac_lsa_and_wdigest_failures() -> None:
    report = evaluate(
        security={
            "enable_lua": 0,
            "consent_admin": 0,
            "secure_desktop": 0,
            "run_as_ppl": None,
            "run_as_ppl_boot": None,
            "wdigest": 1,
        }
    )
    for control_id in (
        "win.uac.enabled",
        "win.uac.admin-prompt",
        "win.uac.secure-desktop",
        "win.lsa.protection",
        "win.credentials.wdigest",
    ):
        assert check(report, control_id).status == FAIL, control_id
    assert check(report, "win.credentials.wdigest").severity == "HIGH"
    assert check(report, "win.lsa.protection").actual == "off (not configured)"


def test_unset_security_values_use_windows_defaults() -> None:
    report = evaluate(
        security={
            "enable_lua": None,
            "consent_admin": None,
            "secure_desktop": None,
            "run_as_ppl": None,
            "run_as_ppl_boot": 2,
            "wdigest": None,
        }
    )
    assert check(report, "win.uac.enabled").actual == "on (default)"
    assert check(report, "win.uac.admin-prompt").evidence == (
        "ConsentPromptBehaviorAdmin not set (default 5)"
    )
    assert check(report, "win.lsa.protection").status == PASS
    assert check(report, "win.credentials.wdigest").status == PASS


# --------------------------------------------------------------------------------------
# Accounts and password policy
# --------------------------------------------------------------------------------------


def test_enabled_guest_and_administrator_fail() -> None:
    accounts = {"rid": 501, "name": "Guest", "disabled": False}  # unrolled single object
    report = evaluate(accounts=accounts)
    assert check(report, "win.accounts.guest").status == FAIL
    assert check(report, "win.accounts.administrator").status == SKIP  # not reported


def test_domain_controller_skips_local_accounts() -> None:
    report = evaluate(os=merged("os", product_type=2))
    assert check(report, "win.accounts.guest").status == SKIP
    assert check(report, "win.accounts.administrator").status == SKIP


def test_parse_net_accounts_english_and_localized() -> None:
    assert win.parse_net_accounts(NET_ACCOUNTS) == {"min_length": 14, "lockout_threshold": 5}
    assert win.parse_net_accounts(NET_ACCOUNTS_LOCALIZED) == {
        "min_length": 8,
        "lockout_threshold": 0,  # "Nie" = never
    }
    assert win.parse_net_accounts("") == {"min_length": None, "lockout_threshold": None}


def test_password_policy_findings() -> None:
    report = evaluate(net_accounts=NET_ACCOUNTS_LOCALIZED)
    assert check(report, "win.password.min-length").actual == "8 characters"
    lockout = check(report, "win.lockout.threshold")
    assert (lockout.status, lockout.actual, lockout.severity) == (
        FAIL,
        "never (no lockout)",
        "MEDIUM",
    )
    ten = NET_ACCOUNTS.replace(
        "Lockout threshold:                                    5",
        "Lockout threshold:                                    10",
    )
    lenient = check(evaluate(net_accounts=ten), "win.lockout.threshold")
    assert (lenient.status, lenient.severity) == (FAIL, "LOW")
    assert check(evaluate(net_accounts=None), "win.password.min-length").status == SKIP


# --------------------------------------------------------------------------------------
# Sockets
# --------------------------------------------------------------------------------------


def test_sockets_are_labelled_filtered_and_sorted() -> None:
    sockets = evaluate().sockets
    keys = [s.key for s in sockets]
    assert keys == [
        "tcp/0.0.0.0:135",
        "tcp/[::]:445",
        "tcp/[fe80::1]:5357",
        "tcp/127.0.0.1:8080",
        "udp/192.0.2.10:137",
        "udp/0.0.0.0:5353",
    ]  # UDP 51234 (dynamic range) dropped, IPv6 scope stripped
    assert sockets[0].process == "svchost (RpcEptMapper,RpcSs)"
    assert sockets[3].process == "devserver" and not sockets[3].is_exposed
    many = win.parse_sockets(
        {
            "proto": "tcp",
            "address": "::",
            "port": 1,
            "pid": 9,
            "process": "svchost",
            "services": "A,B,C,D",
        }
    )
    assert many[0].process == "svchost (A,B,+2)"


def test_socket_collection_failure_is_noted() -> None:
    report = evaluate(errors=["sockets: The term 'Get-NetTCPConnection' is not recognized"])
    assert not report.sockets_available
    assert any("listening sockets not collected" in n for n in report.notes)


# --------------------------------------------------------------------------------------
# Collection
# --------------------------------------------------------------------------------------


def test_collector_script_is_safe_for_the_command_line() -> None:
    assert '"' not in win.COLLECTOR_SCRIPT
    compact = win.compact_script(win.COLLECTOR_SCRIPT)
    assert len(compact) < 12000  # far below the 32767-character Windows command-line limit
    assert not any(line.startswith(("#", " ")) for line in compact.splitlines())
    assert "Set-" not in compact and "Remove-" not in compact  # read-only


def test_collect_facts_uses_plain_command_and_parses_last_json_line() -> None:
    facts = windows_facts()
    runner = FakeRunner({("powershell",): ok("WARNING: something\n" + json.dumps(facts) + "\n")})
    collected, source = win.collect_facts(runner)
    assert collected == facts and source == "powershell"
    argv = runner.calls[0]
    assert argv[:5] == ("powershell", "-NoLogo", "-NoProfile", "-NonInteractive", "-Command")
    assert "-EncodedCommand" not in argv


def test_collect_facts_falls_back_to_pwsh_and_reports_failures() -> None:
    facts = windows_facts()
    collected, source = win.collect_facts(FakeRunner({("pwsh",): ok(json.dumps(facts))}))
    assert collected == facts and source == "pwsh"

    broken = FakeRunner({("powershell",): CommandResult(1, "", "Access is denied.\n")})
    assert win.collect_facts(broken) == (
        None,
        "powershell exited with code 1: Access is denied.",
    )
    assert win.collect_facts(FakeRunner({})) == (None, "PowerShell not found")


def test_run_windows_audit_without_powershell_skips_with_note() -> None:
    report = win.run_windows_audit(runner=FakeRunner({}), today=TODAY)
    assert {c.status for c in report.checks} == {SKIP}
    assert report.notes == ["Windows facts not collected (PowerShell not found): controls skipped"]


@pytest.mark.skipif(sys.platform != "win32", reason="needs Windows PowerShell")
def test_live_collection_on_this_windows_host() -> None:
    report = win.run_windows_audit()
    assert {c.control_id for c in report.checks} == EXPECTED_CONTROLS
    assert report.os_name.startswith("Windows")
    evaluated = [c for c in report.checks if c.status != SKIP]
    assert len(evaluated) >= 15, [c.evidence for c in report.checks if c.status == SKIP]
    assert report.sockets_available


# --------------------------------------------------------------------------------------
# PowerShell remediation
# --------------------------------------------------------------------------------------


def failing_report() -> HardeningReport:
    return evaluate(
        firewall_service="Stopped",
        defender=merged("defender", realtime=False, signature_age=30, tamper=False),
        bitlocker=None,
        bitlocker_shell=2,
        updates=merged("updates", no_auto_update=1, latest_hotfix="2026-01-01"),
        smb={"server_smb1": True, "server_reg": None, "client_present": True, "client_start": 2},
        rdp={"deny": 0, "deny_policy": None, "nla": 0, "nla_policy": None},
        security={
            "enable_lua": 0,
            "consent_admin": 0,
            "secure_desktop": 0,
            "run_as_ppl": 0,
            "run_as_ppl_boot": None,
            "wdigest": 1,
        },
        accounts=[
            {"rid": 500, "name": "Administrator", "disabled": False},
            {"rid": 501, "name": "Guest", "disabled": False},
        ],
        net_accounts=NET_ACCOUNTS_LOCALIZED,
    )


def test_powershell_script_fixes_and_lists_manual_items() -> None:
    script = generate_powershell_script(failing_report().checks)
    assert script.startswith("#Requires -Version 5.1")
    assert "param([switch]$Apply)" in script
    assert "DRY-RUN mode (pass -Apply to make changes)" in script
    for expected in (
        "Set-NetFirewallProfile -Profile Domain, Private, Public -Enabled True "
        "-DefaultInboundAction Block",
        "Start-Service -Name MpsSvc",
        "Set-MpPreference -DisableRealtimeMonitoring $false",
        "Update-MpSignature",
        "Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force",
        "Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart",
        "'config', 'mrxsmb10', 'start=', 'disabled'",
        "Set-RegistryDword 'HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\Terminal "
        "Server\\WinStations\\RDP-Tcp' 'UserAuthentication' 1",
        "'EnableLUA' 1 -Restart",
        "'ConsentPromptBehaviorAdmin' 5",
        "'UseLogonCredential' 0",
        "RunAsPPL",
        "Disable-LocalUser",
        "'/minpwlen:14'",
        "'/lockoutthreshold:5', '/lockoutduration:15', '/lockoutwindow:15'",
        "secedit.exe",
        "netsh.exe",
        "Backup-RegistryKey 'HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Microsoft\\Windows\\"
        "WindowsUpdate\\AU'",
    ):
        assert expected in script, expected
    manual = script.split("# Manual review required", 1)[1]
    for control_id in (
        "win.bitlocker.system",
        "win.updates.recent",
        "win.defender.tamper-protection",
        "win.accounts.administrator",
    ):
        assert f"[{control_id}]" in manual
    assert "[win.firewall.public]" not in manual
    assert script == generate_powershell_script(failing_report().checks)  # deterministic


def test_powershell_script_for_a_clean_host() -> None:
    script = generate_script(evaluate().checks, system="windows")
    assert "# No remediable findings." in script
    assert "Set-NetFirewallProfile" not in script


def test_third_party_antivirus_is_left_for_manual_review() -> None:
    report = evaluate(
        defender=merged("defender", realtime=False, mode="Passive Mode"),
        av_products=[{"name": "Example Antivirus", "state": 262144}],
    )
    script = generate_powershell_script(report.checks)
    assert "Invoke-Step 'Set-MpPreference" not in script
    assert "[win.antivirus.realtime]" in script.split("# Manual review required", 1)[1]


def test_write_script_uses_bom_and_crlf_for_powershell(tmp_path: Path) -> None:
    path = write_script(failing_report().checks, tmp_path / "remediate.ps1", system="windows")
    raw = path.read_bytes()
    assert raw.startswith(b"\xef\xbb\xbf")
    assert b"\r\n" in raw and b"\n" not in raw.replace(b"\r\n", b"")


_POWERSHELL = shutil.which("powershell") or shutil.which("pwsh")


@pytest.mark.skipif(_POWERSHELL is None, reason="PowerShell not installed")
def test_powershell_script_parses_and_dry_runs(tmp_path: Path) -> None:
    script = write_script(failing_report().checks, tmp_path / "remediate.ps1", system="windows")
    parse = (
        "$errors = $null; $tokens = $null; "
        "[void][System.Management.Automation.Language.Parser]::ParseFile("
        f"'{script}', [ref]$tokens, [ref]$errors); "
        "$errors | ForEach-Object { $_.Message }; exit $errors.Count"
    )
    checked = subprocess.run(
        [_POWERSHELL, "-NoProfile", "-NonInteractive", "-Command", parse],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert checked.returncode == 0, checked.stdout + checked.stderr
    dry = subprocess.run(
        [
            _POWERSHELL,
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            str(script),
        ],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert dry.returncode == 0, dry.stdout + dry.stderr
    assert "DRY-RUN mode" in dry.stdout
    assert "dry-run: net accounts /minpwlen:14" in dry.stdout
    assert "dry-run: back up HKEY_LOCAL_MACHINE" in dry.stdout
    assert "manual: [win.bitlocker.system]" in dry.stdout
    assert "done (dry-run)" in dry.stdout
    if sys.platform != "win32":  # never -Apply on Windows: CI runners are elevated
        refused = subprocess.run(
            [_POWERSHELL, "-NoProfile", "-NonInteractive", "-File", str(script), "-Apply"],
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        assert refused.returncode == 1, refused.stdout + refused.stderr
        assert "-Apply only works on Windows" in refused.stdout
