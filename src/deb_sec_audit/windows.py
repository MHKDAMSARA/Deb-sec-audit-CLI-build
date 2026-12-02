"""Native Windows host audit (Windows 10/11, Windows Server 2016 and later).

One read-only PowerShell script (Windows PowerShell 5.1, or PowerShell 7 when that is
all there is) collects *facts*:

* firewall profiles
* Microsoft Defender and Security Center antivirus state
* BitLocker, Secure Boot and memory integrity
* Windows Update policy and patch age
* SMBv1 and Remote Desktop
* UAC and local accounts
* password and lockout policy
* LSA protection and WDigest
* listening sockets

It prints them as one line of ASCII-only JSON. Every control is then evaluated here in
plain Python from that dictionary, so the rules are deterministic and unit-tested
against fixtures.

The script is passed as plain text with ``-Command`` (never ``-EncodedCommand``), so
process-creation logs show exactly what ran. It changes nothing and needs no
administrator rights; BitLocker details are richer when elevated.
"""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
from dataclasses import replace
from datetime import date, datetime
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
)

#: Collection usually takes 5-10 s; the first PowerShell start on a cold machine is slower.
COLLECT_TIMEOUT = 180.0
POWERSHELL_EXECUTABLES: tuple[str, ...] = ("powershell", "pwsh")
#: Default thresholds; a policy file changes them through :class:`Limits`.
SIGNATURE_MAX_AGE_DAYS = DEFAULT_LIMITS.signature_max_age_days
PATCH_MAX_AGE_DAYS = DEFAULT_LIMITS.patch_max_age_days
MIN_PASSWORD_LENGTH = DEFAULT_LIMITS.password_min_length
MAX_LOCKOUT_THRESHOLD = DEFAULT_LIMITS.lockout_threshold_max
#: UDP endpoints in the dynamic range are client sockets that churn between scans.
EPHEMERAL_PORT_START = 49152

# Registry locations: where each observed value lives (used as SARIF locations).
FIREWALL_KEY = r"HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy"
FIREWALL_POLICY_KEY = r"HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall"
DEFENDER_KEY = r"HKLM\SOFTWARE\Microsoft\Windows Defender"
BITLOCKER_KEY = r"HKLM\SYSTEM\CurrentControlSet\Control\BitLockerStatus"
SECUREBOOT_KEY = r"HKLM\SYSTEM\CurrentControlSet\Control\SecureBoot\State"
HVCI_KEY = (
    r"HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios"
    r"\HypervisorEnforcedCodeIntegrity"
)
AU_POLICY_KEY = r"HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU"
UX_SETTINGS_KEY = r"HKLM\SOFTWARE\Microsoft\WindowsUpdate\UX\Settings"
CURRENT_VERSION_KEY = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion"
LANMAN_SERVER_KEY = r"HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters"
MRXSMB10_KEY = r"HKLM\SYSTEM\CurrentControlSet\Services\mrxsmb10"
TERMINAL_SERVER_KEY = r"HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server"
RDP_TCP_KEY = TERMINAL_SERVER_KEY + r"\WinStations\RDP-Tcp"
TS_POLICY_KEY = r"HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services"
UAC_KEY = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
LSA_KEY = r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa"
WDIGEST_KEY = r"HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest"
SAM_ACCOUNT_KEY = r"HKLM\SAM\SAM\Domains\Account"

# --------------------------------------------------------------------------------------
# Fact collection
# --------------------------------------------------------------------------------------

#: Read-only collector. It must stay free of double quotes so it passes through the
#: Windows command line unescaped. Comment lines and indentation are stripped before
#: it is run.
COLLECTOR_SCRIPT = r"""
# deb-sec-audit Windows fact collector: read-only, prints one line of ASCII JSON.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$f = [ordered]@{ schema = 1; errors = @() }
function Get-Fact([string]$Name, [scriptblock]$Block) {
    try { $f[$Name] = & $Block }
    catch { $f[$Name] = $null; $f['errors'] += ('{0}: {1}' -f $Name, $_.Exception.Message) }
}
function Get-Reg([string]$Path, [string]$Name) {
    try { (Get-ItemProperty -LiteralPath $Path -Name $Name).$Name } catch { $null }
}
Get-Fact 'os' {
    $o = Get-CimInstance -ClassName Win32_OperatingSystem
    $cv = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $sm = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment'
    [ordered]@{ caption = [string]$o.Caption; version = [string]$o.Version
        build = [string]$o.BuildNumber; product_type = [int]$o.ProductType
        display_version = Get-Reg $cv 'DisplayVersion'; ubr = Get-Reg $cv 'UBR'
        release_id = Get-Reg $cv 'ReleaseId'; edition = Get-Reg $cv 'EditionID'
        installation_type = Get-Reg $cv 'InstallationType'
        arch = Get-Reg $sm 'PROCESSOR_ARCHITECTURE' }
}
Get-Fact 'is_admin' {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}
Get-Fact 'firewall' {
    $store = 'ActiveStore'
    $p = try { Get-NetFirewallProfile -PolicyStore ActiveStore }
        catch { $store = 'PersistentStore'; Get-NetFirewallProfile }
    foreach ($x in $p) {
        [ordered]@{ name = [string]$x.Name; enabled = [string]$x.Enabled
            inbound = [string]$x.DefaultInboundAction; store = $store }
    }
}
Get-Fact 'firewall_service' { [string](Get-Service -Name MpsSvc).Status }
Get-Fact 'firewall_reg' {
    $local = 'HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\'
    $policy = 'HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\'
    foreach ($n in 'Domain', 'Private', 'Public') {
        $key = if ($n -eq 'Private') { 'StandardProfile' } else { $n + 'Profile' }
        [ordered]@{ name = $n; local = Get-Reg ($local + $key) 'EnableFirewall'
            policy = Get-Reg ($policy + $n + 'Profile') 'EnableFirewall' }
    }
}
Get-Fact 'defender' {
    $m = Get-MpComputerStatus
    [ordered]@{ realtime = [bool]$m.RealTimeProtectionEnabled; antivirus = [bool]$m.AntivirusEnabled
        service = [bool]$m.AMServiceEnabled; signature_age = [int]$m.AntivirusSignatureAge
        signature_version = [string]$m.AntivirusSignatureVersion; mode = [string]$m.AMRunningMode
        tamper = $m.IsTamperProtected }
}
Get-Fact 'av_products' {
    foreach ($a in Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct) {
        [ordered]@{ name = [string]$a.displayName; state = [int]$a.productState }
    }
}
Get-Fact 'bitlocker' {
    $v = Get-BitLockerVolume -MountPoint $env:SystemDrive
    [ordered]@{ protection = [string]$v.ProtectionStatus; status = [string]$v.VolumeStatus
        percent = [double]$v.EncryptionPercentage; method = [string]$v.EncryptionMethod }
}
Get-Fact 'bitlocker_shell' {
    $shell = New-Object -ComObject Shell.Application
    $shell.NameSpace($env:SystemDrive).Self.ExtendedProperty('System.Volume.BitLockerProtection')
}
Get-Fact 'secure_boot' {
    $state = try { [string](Confirm-SecureBootUEFI) } catch { $_.Exception.GetType().Name }
    $key = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State'
    [ordered]@{ enabled = Get-Reg $key 'UEFISecureBootEnabled'
        firmware = [string]$env:firmware_type; cmdlet = $state }
}
Get-Fact 'device_guard' {
    $d = Get-CimInstance -Namespace root/Microsoft/Windows/DeviceGuard -ClassName Win32_DeviceGuard
    [ordered]@{ vbs = [int]$d.VirtualizationBasedSecurityStatus
        running = @($d.SecurityServicesRunning | ForEach-Object { [int]$_ }) }
}
Get-Fact 'updates' {
    $au = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU'
    $ux = 'HKLM:\SOFTWARE\Microsoft\WindowsUpdate\UX\Settings'
    $all = @(Get-HotFix)
    $dated = foreach ($h in $all) { try { if ($h.InstalledOn) { $h } } catch { } }
    $last = $dated | Sort-Object -Property InstalledOn -Descending | Select-Object -First 1
    [ordered]@{ no_auto_update = Get-Reg $au 'NoAutoUpdate'; au_options = Get-Reg $au 'AUOptions'
        service_start = [string](Get-Service -Name wuauserv).StartType
        paused_until = Get-Reg $ux 'PauseUpdatesExpiryTime'
        quality_paused_until = Get-Reg $ux 'PauseQualityUpdatesEndTime'
        hotfix_count = $all.Count
        latest_hotfix = if ($last) { $last.InstalledOn.ToString('yyyy-MM-dd') } else { $null }
        latest_hotfix_id = if ($last) { [string]$last.HotFixID } else { $null }
        hotfix_ids = @($all | ForEach-Object { [string]$_.HotFixID } | Sort-Object -Unique) }
}
Get-Fact 'smb' {
    $server = try { [bool](Get-SmbServerConfiguration).EnableSMB1Protocol } catch { $null }
    $mrx = 'HKLM:\SYSTEM\CurrentControlSet\Services\mrxsmb10'
    $lanman = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'
    [ordered]@{ server_smb1 = $server; server_reg = Get-Reg $lanman 'SMB1'
        client_present = Test-Path -LiteralPath $mrx; client_start = Get-Reg $mrx 'Start' }
}
Get-Fact 'rdp' {
    $ts = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
    $pol = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
    [ordered]@{ deny = Get-Reg $ts 'fDenyTSConnections'
        deny_policy = Get-Reg $pol 'fDenyTSConnections'
        nla = Get-Reg ($ts + '\WinStations\RDP-Tcp') 'UserAuthentication'
        nla_policy = Get-Reg $pol 'UserAuthentication' }
}
Get-Fact 'security' {
    $sys = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
    $lsa = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
    $wdigest = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest'
    [ordered]@{ enable_lua = Get-Reg $sys 'EnableLUA'
        consent_admin = Get-Reg $sys 'ConsentPromptBehaviorAdmin'
        secure_desktop = Get-Reg $sys 'PromptOnSecureDesktop'; run_as_ppl = Get-Reg $lsa 'RunAsPPL'
        run_as_ppl_boot = Get-Reg $lsa 'RunAsPPLBoot'
        wdigest = Get-Reg $wdigest 'UseLogonCredential' }
}
Get-Fact 'accounts' {
    foreach ($u in Get-CimInstance -ClassName Win32_UserAccount -Filter 'LocalAccount=True') {
        $rid = $u.SID.Substring($u.SID.LastIndexOf('-') + 1)
        if ($rid -eq '500' -or $rid -eq '501') {
            [ordered]@{ rid = [int]$rid; name = [string]$u.Name; disabled = [bool]$u.Disabled }
        }
    }
}
Get-Fact 'net_accounts' { (& net.exe accounts) -join [Environment]::NewLine }
Get-Fact 'sockets' {
    $names = @{}
    foreach ($p in Get-Process) { $names[[int]$p.Id] = [string]$p.ProcessName }
    $services = @{}
    foreach ($s in Get-CimInstance -ClassName Win32_Service -Filter 'ProcessId <> 0') {
        $services[[int]$s.ProcessId] = @($services[[int]$s.ProcessId]) + [string]$s.Name
    }
    $rows = @()
    foreach ($c in Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue) {
        $rows += ,@('tcp', $c)
    }
    foreach ($c in Get-NetUDPEndpoint -ErrorAction SilentlyContinue) {
        if ($c.LocalPort -lt 49152) { $rows += ,@('udp', $c) }
    }
    foreach ($r in $rows) {
        $owner = [int]$r[1].OwningProcess
        [ordered]@{ proto = $r[0]; address = [string]$r[1].LocalAddress; port = [int]$r[1].LocalPort
            pid = $owner; process = $names[$owner]
            services = (@($services[$owner]) | Where-Object { $_ } | Sort-Object) -join ',' }
    }
}
$json = $f | ConvertTo-Json -Depth 6 -Compress
$escape = { param($m) '\u{0:x4}' -f [int][char]$m.Value }
try { [regex]::Replace($json, '[^\x00-\x7F]', $escape) } catch { $json }
"""


def compact_script(script: str) -> str:
    """Drop comment lines, blank lines and indentation (shorter command line)."""
    lines = (line.strip() for line in script.splitlines())
    return "\n".join(line for line in lines if line and not line.startswith("#"))


def _default_runner(args: Sequence[str]) -> CommandResult | None:
    return run_command(args, timeout=COLLECT_TIMEOUT)


def collect_facts(runner: CommandRunner | None = None) -> tuple[dict[str, Any] | None, str]:
    """Run the collector; return ``(facts, source)`` or ``(None, reason)``."""
    runner = runner or _default_runner
    script = compact_script(COLLECTOR_SCRIPT)
    for executable in POWERSHELL_EXECUTABLES:
        result = runner(
            [executable, "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", script]
        )
        if result is None:
            continue
        # Warnings are written to stdout too; the facts are the last JSON line.
        for line in reversed(result.stdout.splitlines()):
            if line.startswith("{"):
                try:
                    facts = json.loads(line)
                except ValueError:
                    break
                if isinstance(facts, dict):
                    return facts, executable
                break
        detail = (result.stderr.strip().splitlines() or ["no JSON output"])[0]
        return None, f"{executable} exited with code {result.returncode}: {detail[:200]}"
    return None, "PowerShell not found"


# --------------------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------------------


def _dicts(value: Any) -> list[dict[str, Any]]:
    """PowerShell unrolls one-element arrays; normalise ``None | dict | list`` to a list."""
    if value is None:
        return []
    items = value if isinstance(value, list) else [value]
    return [item for item in items if isinstance(item, dict)]


def _fact(facts: dict[str, Any], name: str) -> dict[str, Any] | None:
    value = facts.get(name)
    return value if isinstance(value, dict) else None


def _int(value: Any) -> int | None:
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    if isinstance(value, float) and value.is_integer():
        return int(value)
    if isinstance(value, str) and value.strip().lstrip("-").isdigit():
        return int(value.strip())
    return None


def _reg(name: str, value: int | None, default: str = "") -> str:
    """Evidence text for a registry value that may be absent."""
    if value is not None:
        return f"{name}={value}"
    return f"{name} not set" + (f" (default {default})" if default else "")


def _parse_day(value: Any) -> date | None:
    """``yyyy-mm-dd`` or an ISO timestamp (``2026-12-08T09:00:00Z``) as a date."""
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    try:
        return datetime.fromisoformat(text.replace("Z", "+00:00")).date()
    except ValueError:
        match = re.match(r"(\d{4})-(\d{2})-(\d{2})", text)
        if not match:
            return None
        try:
            return date(int(match.group(1)), int(match.group(2)), int(match.group(3)))
        except ValueError:
            return None


def windows_os_facts(facts: dict[str, Any]) -> dict[str, Any]:
    """The OS fact plus the installed KB list, for the Windows CVE scan."""
    os_info = dict(_fact(facts, "os") or {})
    if not os_info:
        return {}
    updates = _fact(facts, "updates") or {}
    raw = updates.get("hotfix_ids")
    ids = raw if isinstance(raw, list) else [raw] if raw else []
    os_info["hotfix_ids"] = sorted({str(i).strip().upper() for i in ids if str(i).strip()})
    return os_info


def os_description(os_info: dict[str, Any] | None) -> tuple[str, str]:
    """``("Windows 11 Pro 24H2 (build 26100.2605)", "10.0.26100.2605")`` from the os fact."""
    if not os_info:
        return "Windows", ""
    caption = re.sub(r"^Microsoft\s+", "", str(os_info.get("caption") or "Windows").strip())
    display = str(os_info.get("display_version") or "").strip()
    build = str(os_info.get("build") or "").strip()
    ubr = _int(os_info.get("ubr"))
    name = " ".join(part for part in (caption, display) if part)
    if build:
        name += f" (build {build}.{ubr})" if ubr is not None else f" (build {build})"
    version = str(os_info.get("version") or "").strip()
    version_id = f"{version}.{ubr}" if version and ubr is not None else version
    return name, version_id


# --------------------------------------------------------------------------------------
# Firewall
# --------------------------------------------------------------------------------------

FIREWALL_PROFILES: tuple[str, ...] = ("Domain", "Private", "Public")
_FIREWALL_LOCAL_KEY = {
    "Domain": "DomainProfile",
    "Private": "StandardProfile",
    "Public": "PublicProfile",
}
FIREWALL_SPECS: dict[str, ControlSpec] = {
    name: ControlSpec(
        control_id=f"win.firewall.{name.lower()}",
        category="firewall",
        title=f"Windows Firewall {name} profile enabled",
        expected="on, inbound blocked by default",
        severity="HIGH",
        location=f"{FIREWALL_KEY}\\{_FIREWALL_LOCAL_KEY[name]}",
        remediation=f"Set-NetFirewallProfile -Profile {name} -Enabled True "
        "-DefaultInboundAction Block (elevated PowerShell)",
    )
    for name in FIREWALL_PROFILES
}


def check_firewall(facts: dict[str, Any]) -> list[CheckResult]:
    service = facts.get("firewall_service")
    profiles = {str(p.get("name", "")).lower(): p for p in _dicts(facts.get("firewall"))}
    registry = {str(p.get("name", "")).lower(): p for p in _dicts(facts.get("firewall_reg"))}
    results: list[CheckResult] = []
    for name in FIREWALL_PROFILES:
        spec = FIREWALL_SPECS[name]
        if isinstance(service, str) and service and service.lower() != "running":
            results.append(
                spec.result(FAIL, f"off (firewall service MpsSvc {service.lower()})", "Get-Service")
            )
            continue
        profile = profiles.get(name.lower())
        if profile is not None:
            enabled = str(profile.get("enabled", "")).lower()
            inbound = str(profile.get("inbound", "")).lower()
            evidence = (
                f"Get-NetFirewallProfile -PolicyStore {profile.get('store') or 'ActiveStore'}"
            )
            if enabled == "false":
                results.append(spec.result(FAIL, "off", evidence))
                continue
            if enabled in {"true", "notconfigured"}:
                if inbound == "allow":
                    actual = "on, but inbound connections are allowed by default"
                    results.append(spec.result(FAIL, actual, evidence))
                else:
                    suffix = "" if enabled == "true" else " (not configured: Windows default)"
                    results.append(spec.result(PASS, "on" + suffix, evidence))
                continue
        reg = registry.get(name.lower())
        if reg is not None:
            policy, local = _int(reg.get("policy")), _int(reg.get("local"))
            if policy is not None:
                value, source = policy, "Group Policy"
                location = f"{FIREWALL_POLICY_KEY}\\{name}Profile"
            else:
                value, source, location = local, "local policy", spec.location
            if value is not None:
                results.append(
                    spec.result(
                        PASS if value == 1 else FAIL,
                        "on" if value == 1 else "off",
                        f"registry EnableFirewall={value} ({source})",
                        location=location,
                    )
                )
                continue
        results.append(spec.skip("firewall profile state unavailable"))
    return results


# --------------------------------------------------------------------------------------
# Antivirus
# --------------------------------------------------------------------------------------

AV_REALTIME = ControlSpec(
    "win.antivirus.realtime",
    "antivirus",
    "Real-time antivirus protection",
    "on (Microsoft Defender or another registered antivirus)",
    "HIGH",
    DEFENDER_KEY + r"\Real-Time Protection",
    "Set-MpPreference -DisableRealtimeMonitoring $false, or turn on your antivirus",
)
AV_SIGNATURES = ControlSpec(
    "win.antivirus.signatures",
    "antivirus",
    "Antivirus signatures up to date",
    f"<= {SIGNATURE_MAX_AGE_DAYS} days old",
    "MEDIUM",
    DEFENDER_KEY + r"\Signature Updates",
    "Update-MpSignature (or update your antivirus)",
)
DEFENDER_TAMPER = ControlSpec(
    "win.defender.tamper-protection",
    "antivirus",
    "Microsoft Defender Tamper Protection",
    "on",
    "MEDIUM",
    DEFENDER_KEY + r"\Features",
    "Windows Security > Virus & threat protection > Manage settings > Tamper Protection",
)
_PASSIVE_MODES = frozenset({"passive mode", "sxs passive mode", "edr block mode"})


def av_product_enabled(state: int) -> bool:
    """Security Center ``productState``: scanner nibble 1 = on (undocumented, stable)."""
    return (state >> 12) & 0xF == 1


def av_definitions_current(state: int) -> bool:
    return state & 0xFF == 0


def check_antivirus(facts: dict[str, Any], limits: Limits = DEFAULT_LIMITS) -> list[CheckResult]:
    signatures = replace(AV_SIGNATURES, expected=f"<= {limits.signature_max_age_days} days old")
    defender = _fact(facts, "defender")
    products = [
        (str(p.get("name") or "unknown antivirus"), _int(p.get("state")))
        for p in _dicts(facts.get("av_products"))
    ]
    third_party = sorted(
        (name, state)
        for name, state in products
        if state is not None and "defender" not in name.lower() and av_product_enabled(state)
    )
    mode = str(defender.get("mode") or "") if defender else ""
    defender_active = bool(
        defender
        and defender.get("realtime") is True
        and defender.get("antivirus") is not False
        and mode.lower() not in _PASSIVE_MODES
    )
    center = "Windows Security Center (root/SecurityCenter2)"
    results: list[CheckResult] = []

    if defender_active:
        evidence = "Get-MpComputerStatus: RealTimeProtectionEnabled=True" + (
            f", AMRunningMode={mode}" if mode else ""
        )
        results.append(AV_REALTIME.result(PASS, "Microsoft Defender: on", evidence))
    elif third_party:
        results.append(AV_REALTIME.result(PASS, f"{third_party[0][0]}: on", center))
    elif defender is not None and mode.lower() in _PASSIVE_MODES:
        # Another antivirus is registered (so Defender stepped back) but none is protecting.
        actual = f"Microsoft Defender in {mode} and no other antivirus reports protection on"
        results.append(
            AV_REALTIME.result(
                FAIL, actual, f"Get-MpComputerStatus: AMRunningMode={mode}; {center}"
            )
        )
    elif defender is not None:
        results.append(
            AV_REALTIME.result(
                FAIL, "Microsoft Defender real-time protection off", "Get-MpComputerStatus"
            )
        )
    elif products:
        names = ", ".join(sorted(name for name, _ in products))
        actual = "no antivirus reports real-time protection on"
        results.append(AV_REALTIME.result(FAIL, actual, f"{center}: {names}"))
    else:
        results.append(AV_REALTIME.skip("antivirus status unavailable"))

    if third_party and not defender_active:
        name, state = third_party[0]
        current = av_definitions_current(state)
        results.append(
            signatures.result(
                PASS if current else FAIL,
                f"{name}: {'up to date' if current else 'out of date'}",
                f"{center}: productState 0x{state:06x}",
            )
        )
    elif defender is not None and _int(defender.get("signature_age")) is not None:
        age = _int(defender.get("signature_age")) or 0
        version = defender.get("signature_version") or "?"
        actual = "never updated" if age >= 65535 else f"{age} day(s) old (version {version})"
        results.append(
            signatures.result(
                PASS if age <= limits.signature_max_age_days else FAIL,
                actual,
                "Get-MpComputerStatus: AntivirusSignatureAge",
            )
        )
    else:
        results.append(signatures.skip("signature age unavailable"))

    if third_party and not defender_active:
        results.append(
            DEFENDER_TAMPER.skip(f"not applicable: {third_party[0][0]} is the active antivirus")
        )
    else:
        tamper = defender.get("tamper") if defender else None
        if tamper is True:
            results.append(DEFENDER_TAMPER.result(PASS, "on", "Get-MpComputerStatus"))
        elif tamper is False:
            results.append(DEFENDER_TAMPER.result(FAIL, "off", "Get-MpComputerStatus"))
        else:
            results.append(DEFENDER_TAMPER.skip("tamper protection state unavailable"))
    return results


# --------------------------------------------------------------------------------------
# Disk encryption, boot and platform protections
# --------------------------------------------------------------------------------------

BITLOCKER = ControlSpec(
    "win.bitlocker.system",
    "encryption",
    "System drive encrypted (BitLocker / Device Encryption)",
    "protection on",
    "HIGH",
    BITLOCKER_KEY,
    "Back up the recovery key, then turn on BitLocker (Control Panel > BitLocker Drive "
    "Encryption) or Device encryption (Settings > Privacy & security)",
)
SECURE_BOOT = ControlSpec(
    "win.secureboot",
    "platform",
    "UEFI Secure Boot enabled",
    "on",
    "MEDIUM",
    SECUREBOOT_KEY,
    "Enable Secure Boot in the UEFI firmware settings (boot in UEFI mode, not legacy/CSM)",
)
MEMORY_INTEGRITY = ControlSpec(
    "win.memory-integrity",
    "platform",
    "Memory integrity (HVCI) running",
    "on",
    "MEDIUM",
    HVCI_KEY,
    "Windows Security > Device security > Core isolation > Memory integrity",
)

#: Explorer's ``System.Volume.BitLockerProtection`` values (readable without elevation).
SHELL_BITLOCKER: dict[int, tuple[str, bool]] = {
    0: ("not protected (no BitLocker or Device Encryption on this volume)", False),
    1: ("on", True),
    2: ("off", False),
    3: ("encryption in progress", False),
    4: ("decryption in progress", False),
    5: ("protection suspended", False),
    6: ("on (locked)", True),
    8: ("waiting for activation (key stored in the clear)", False),
}


def check_bitlocker(facts: dict[str, Any]) -> CheckResult:
    volume = _fact(facts, "bitlocker")
    if volume is not None and volume.get("protection"):
        protection = str(volume.get("protection"))
        status = str(volume.get("status") or "unknown")
        if protection.lower() == "on":
            method = str(volume.get("method") or "").strip()
            detail = f"{status}, {method}" if method and method.lower() != "none" else status
            return BITLOCKER.result(PASS, f"on ({detail})", "Get-BitLockerVolume")
        percent = volume.get("percent")
        share = f", {percent:.0f}% encrypted" if isinstance(percent, (int, float)) else ""
        return BITLOCKER.result(
            FAIL, f"protection {protection.lower()} ({status}{share})", "Get-BitLockerVolume"
        )
    shell = _int(facts.get("bitlocker_shell"))
    if shell is None:
        return BITLOCKER.skip("BitLocker state unavailable (run elevated for Get-BitLockerVolume)")
    label, protected = SHELL_BITLOCKER.get(shell, (f"state {shell}", False))
    evidence = f"Explorer System.Volume.BitLockerProtection={shell}"
    return BITLOCKER.result(PASS if protected else FAIL, label, evidence)


def check_secure_boot(facts: dict[str, Any]) -> CheckResult:
    info = _fact(facts, "secure_boot")
    if info is None:
        return SECURE_BOOT.skip("Secure Boot state unavailable")
    enabled = _int(info.get("enabled"))
    firmware = str(info.get("firmware") or "").strip()
    cmdlet = str(info.get("cmdlet") or "").strip()
    if enabled == 1 or cmdlet == "True":
        source = "registry UEFISecureBootEnabled=1" if enabled == 1 else "Confirm-SecureBootUEFI"
        return SECURE_BOOT.result(PASS, "on", source)
    if firmware.lower() == "legacy" or cmdlet == "PlatformNotSupportedException":
        return SECURE_BOOT.result(
            FAIL, "legacy BIOS boot (Secure Boot unavailable)", f"firmware type {firmware or '?'}"
        )
    if enabled == 0 or cmdlet == "False":
        return SECURE_BOOT.result(FAIL, "off", "registry UEFISecureBootEnabled=0")
    return SECURE_BOOT.skip("Secure Boot state not reported")


_VBS_STATUS = {0: "VBS off", 1: "VBS configured but not running", 2: "VBS running"}


def check_memory_integrity(facts: dict[str, Any]) -> CheckResult:
    info = _fact(facts, "device_guard")
    if info is None:
        return MEMORY_INTEGRITY.skip("Device Guard status unavailable")
    running_raw = info.get("running")
    items = running_raw if isinstance(running_raw, list) else [running_raw]
    running = {value for value in (_int(item) for item in items) if value is not None}
    evidence = "Win32_DeviceGuard SecurityServicesRunning"
    if 2 in running:
        return MEMORY_INTEGRITY.result(PASS, "on (HVCI running)", evidence)
    vbs = _int(info.get("vbs"))
    detail = _VBS_STATUS.get(vbs, f"VBS status {vbs}") if vbs is not None else "VBS unknown"
    return MEMORY_INTEGRITY.result(FAIL, f"off ({detail})", evidence)


# --------------------------------------------------------------------------------------
# Windows Update
# --------------------------------------------------------------------------------------

UPDATES_AUTO = ControlSpec(
    "win.updates.auto",
    "patching",
    "Automatic Windows updates",
    "automatic download and install, not paused",
    "HIGH",
    AU_POLICY_KEY,
    "Remove NoAutoUpdate / AUOptions=2 policies, keep the Windows Update service enabled "
    "and resume paused updates (Settings > Windows Update)",
)
UPDATES_RECENT = ControlSpec(
    "win.updates.recent",
    "patching",
    "Recent Windows update installed",
    f"<= {PATCH_MAX_AGE_DAYS} days ago",
    "HIGH",
    CURRENT_VERSION_KEY,
    "Install the latest cumulative update (Settings > Windows Update > Check for updates)",
)
_AU_OPTIONS = {
    3: "auto download, notify to install",
    4: "auto download and scheduled install",
    5: "local administrator chooses",
    7: "auto download, notify to restart",
}


def check_updates(
    facts: dict[str, Any], today: date, limits: Limits = DEFAULT_LIMITS
) -> list[CheckResult]:
    recent_spec = replace(UPDATES_RECENT, expected=f"<= {limits.patch_max_age_days} days ago")
    info = _fact(facts, "updates")
    if info is None:
        return [
            UPDATES_AUTO.skip("update settings unavailable"),
            recent_spec.skip("unavailable"),
        ]

    reasons: list[str] = []
    no_auto = _int(info.get("no_auto_update"))
    options = _int(info.get("au_options"))
    service = str(info.get("service_start") or "")
    if no_auto == 1:
        reasons.append("disabled by policy (NoAutoUpdate=1)")
    if options == 2:
        reasons.append("policy only notifies (AUOptions=2)")
    if service.lower() == "disabled":
        reasons.append("Windows Update service disabled")
    paused = [
        day
        for day in (_parse_day(info.get(k)) for k in ("paused_until", "quality_paused_until"))
        if day is not None and day >= today
    ]
    if paused:
        reasons.append(f"updates paused until {max(paused).isoformat()}")
    policy = ", ".join(
        f"{name}={value}"
        for name, value in (("NoAutoUpdate", no_auto), ("AUOptions", options))
        if value is not None
    )
    evidence = (
        f"{('AU policy ' + policy) if policy else 'no update policy'}; wuauserv {service or '?'}"
    )
    if reasons:
        auto = UPDATES_AUTO.result(FAIL, "; ".join(reasons), evidence)
    elif options is not None:
        label = _AU_OPTIONS.get(options, f"AUOptions={options}")
        auto = UPDATES_AUTO.result(PASS, f"automatic ({label})", evidence)
    else:
        auto = UPDATES_AUTO.result(PASS, "automatic (Windows default)", evidence)

    latest = _parse_day(info.get("latest_hotfix"))
    count = _int(info.get("hotfix_count"))
    os_info = _fact(facts, "os") or {}
    build = str(os_info.get("build") or "?")
    ubr = _int(os_info.get("ubr"))
    evidence = (
        f"Get-HotFix ({count if count is not None else '?'} updates); "
        f"OS build {build}{f'.{ubr}' if ubr is not None else ''}"
    )
    if latest is None:
        recent = recent_spec.skip("no installed update reports an install date (Get-HotFix)")
    else:
        age = max(0, (today - latest).days)
        kb = str(info.get("latest_hotfix_id") or "update")
        actual = f"{kb} installed {latest.isoformat()} ({age} days ago)"
        recent = recent_spec.result(
            PASS if age <= limits.patch_max_age_days else FAIL, actual, evidence
        )
    return [auto, recent]


# --------------------------------------------------------------------------------------
# Network services: SMBv1 and Remote Desktop
# --------------------------------------------------------------------------------------

SMB1_SERVER = ControlSpec(
    "win.smb1.server",
    "network",
    "SMBv1 server disabled",
    "disabled",
    "HIGH",
    LANMAN_SERVER_KEY,
    "Set-SmbServerConfiguration -EnableSMB1Protocol $false; "
    "Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol",
)
SMB1_CLIENT = ControlSpec(
    "win.smb1.client",
    "network",
    "SMBv1 client disabled",
    "disabled or not installed",
    "MEDIUM",
    MRXSMB10_KEY,
    "Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol",
)
RDP_NLA = ControlSpec(
    "win.rdp.nla",
    "network",
    "Remote Desktop requires Network Level Authentication",
    "RDP off, or NLA required",
    "HIGH",
    RDP_TCP_KEY,
    "Set UserAuthentication=1 under the RDP-Tcp key (System Properties > Remote > "
    "Allow connections only with Network Level Authentication)",
)


def check_smb(facts: dict[str, Any]) -> list[CheckResult]:
    info = _fact(facts, "smb")
    if info is None:
        return [SMB1_SERVER.skip("SMB settings unavailable"), SMB1_CLIENT.skip("unavailable")]
    server = info.get("server_smb1")
    if server is True:
        smb_server = SMB1_SERVER.result(FAIL, "enabled", "Get-SmbServerConfiguration")
    elif server is False:
        smb_server = SMB1_SERVER.result(PASS, "disabled", "Get-SmbServerConfiguration")
    else:
        reg = _int(info.get("server_reg"))
        evidence = f"registry SMB1={reg}"
        if reg == 0:
            smb_server = SMB1_SERVER.result(PASS, "disabled", evidence)
        elif reg is not None:
            smb_server = SMB1_SERVER.result(FAIL, "enabled", evidence)
        else:
            smb_server = SMB1_SERVER.skip("SMBv1 server state unavailable")

    start = _int(info.get("client_start"))
    if info.get("client_present") is False:
        smb_client = SMB1_CLIENT.result(PASS, "not installed", "mrxsmb10 driver absent")
    elif start == 4:
        smb_client = SMB1_CLIENT.result(PASS, "disabled", "mrxsmb10 Start=4")
    elif start is not None:
        smb_client = SMB1_CLIENT.result(FAIL, "enabled", f"mrxsmb10 Start={start}")
    else:
        smb_client = SMB1_CLIENT.skip("SMBv1 client state unavailable")
    return [smb_server, smb_client]


def check_rdp(facts: dict[str, Any]) -> CheckResult:
    info = _fact(facts, "rdp")
    if info is None:
        return RDP_NLA.skip("Remote Desktop settings unavailable")
    deny_policy, nla_policy = _int(info.get("deny_policy")), _int(info.get("nla_policy"))
    deny = deny_policy if deny_policy is not None else _int(info.get("deny"))
    nla = nla_policy if nla_policy is not None else _int(info.get("nla"))
    deny_where = TS_POLICY_KEY if deny_policy is not None else TERMINAL_SERVER_KEY
    nla_where = TS_POLICY_KEY if nla_policy is not None else RDP_TCP_KEY
    if deny == 1:
        return RDP_NLA.result(
            PASS, "Remote Desktop off", "fDenyTSConnections=1", location=deny_where
        )
    if nla == 1:
        return RDP_NLA.result(
            PASS, "Remote Desktop on, NLA required", "UserAuthentication=1", location=nla_where
        )
    if nla == 0:
        return RDP_NLA.result(
            FAIL,
            "Remote Desktop on without Network Level Authentication",
            "UserAuthentication=0",
            location=nla_where,
        )
    return RDP_NLA.skip("Remote Desktop settings not reported")


# --------------------------------------------------------------------------------------
# UAC, LSA and credential protection
# --------------------------------------------------------------------------------------

UAC_ENABLED = ControlSpec(
    "win.uac.enabled",
    "uac",
    "User Account Control enabled",
    "EnableLUA=1",
    "HIGH",
    UAC_KEY,
    "Set EnableLUA=1 and restart",
)
UAC_ADMIN_PROMPT = ControlSpec(
    "win.uac.admin-prompt",
    "uac",
    "UAC prompts administrators before elevating",
    "ConsentPromptBehaviorAdmin != 0",
    "MEDIUM",
    UAC_KEY,
    "Set ConsentPromptBehaviorAdmin=5 (Windows default) or 2 (CIS)",
)
UAC_SECURE_DESKTOP = ControlSpec(
    "win.uac.secure-desktop",
    "uac",
    "UAC prompts on the secure desktop",
    "PromptOnSecureDesktop=1",
    "LOW",
    UAC_KEY,
    "Set PromptOnSecureDesktop=1",
)
LSA_PROTECTION = ControlSpec(
    "win.lsa.protection",
    "credentials",
    "LSA protection (RunAsPPL)",
    "RunAsPPL=1 or 2",
    "MEDIUM",
    LSA_KEY,
    "Set RunAsPPL=2 (Windows 11 22H2+) or 1 and restart; check third-party LSA plug-ins",
)
WDIGEST = ControlSpec(
    "win.credentials.wdigest",
    "credentials",
    "WDigest does not keep plaintext credentials",
    "UseLogonCredential=0 or not set",
    "HIGH",
    WDIGEST_KEY,
    "Set UseLogonCredential=0 (or delete the value)",
)
_CONSENT_LABELS = {
    1: "prompt for credentials on the secure desktop",
    2: "prompt for consent on the secure desktop",
    3: "prompt for credentials",
    4: "prompt for consent",
    5: "prompt for consent for non-Windows binaries",
}


def check_security_settings(facts: dict[str, Any]) -> list[CheckResult]:
    info = _fact(facts, "security")
    specs = (UAC_ENABLED, UAC_ADMIN_PROMPT, UAC_SECURE_DESKTOP, LSA_PROTECTION, WDIGEST)
    if info is None:
        return [spec.skip("security settings unavailable") for spec in specs]
    results: list[CheckResult] = []

    lua = _int(info.get("enable_lua"))
    if lua == 0:
        results.append(UAC_ENABLED.result(FAIL, "off", "EnableLUA=0"))
    else:
        results.append(
            UAC_ENABLED.result(
                PASS, "on" if lua is not None else "on (default)", _reg("EnableLUA", lua, "1")
            )
        )

    consent = _int(info.get("consent_admin"))
    if consent == 0:
        results.append(
            UAC_ADMIN_PROMPT.result(
                FAIL, "elevate without prompting", "ConsentPromptBehaviorAdmin=0"
            )
        )
    else:
        value = 5 if consent is None else consent
        label = _CONSENT_LABELS.get(value, f"ConsentPromptBehaviorAdmin={value}")
        results.append(
            UAC_ADMIN_PROMPT.result(PASS, label, _reg("ConsentPromptBehaviorAdmin", consent, "5"))
        )

    secure = _int(info.get("secure_desktop"))
    results.append(
        UAC_SECURE_DESKTOP.result(
            FAIL if secure == 0 else PASS,
            "off" if secure == 0 else "on",
            _reg("PromptOnSecureDesktop", secure, "1"),
        )
    )

    ppl, boot = _int(info.get("run_as_ppl")), _int(info.get("run_as_ppl_boot"))
    if ppl in {1, 2}:
        results.append(LSA_PROTECTION.result(PASS, f"on (RunAsPPL={ppl})", "registry RunAsPPL"))
    elif boot in {1, 2}:
        results.append(
            LSA_PROTECTION.result(PASS, f"on (RunAsPPLBoot={boot})", "registry RunAsPPLBoot")
        )
    else:
        actual = f"off (RunAsPPL={ppl})" if ppl is not None else "off (not configured)"
        results.append(LSA_PROTECTION.result(FAIL, actual, "registry RunAsPPL"))

    wdigest = _int(info.get("wdigest"))
    if wdigest == 1:
        results.append(
            WDIGEST.result(
                FAIL,
                "on: plaintext passwords kept in LSASS memory",
                "UseLogonCredential=1",
            )
        )
    else:
        actual = "off" if wdigest is not None else "off (default since Windows 8.1)"
        results.append(WDIGEST.result(PASS, actual, _reg("UseLogonCredential", wdigest)))
    return results


# --------------------------------------------------------------------------------------
# Accounts and password policy
# --------------------------------------------------------------------------------------

GUEST_ACCOUNT = ControlSpec(
    "win.accounts.guest",
    "accounts",
    "Built-in Guest account disabled",
    "disabled",
    "MEDIUM",
    SAM_ACCOUNT_KEY + r"\Users\000001F5",
    "Disable-LocalUser for the account with RID 501",
)
ADMIN_ACCOUNT = ControlSpec(
    "win.accounts.administrator",
    "accounts",
    "Built-in Administrator account disabled",
    "disabled",
    "LOW",
    SAM_ACCOUNT_KEY + r"\Users\000001F4",
    "Use a named administrator account, then disable the built-in Administrator (RID 500)",
)
PASSWORD_LENGTH = ControlSpec(
    "win.password.min-length",
    "accounts",
    "Minimum password length",
    f">= {MIN_PASSWORD_LENGTH}",
    "MEDIUM",
    SAM_ACCOUNT_KEY,
    f"net accounts /minpwlen:{MIN_PASSWORD_LENGTH}",
)
LOCKOUT_THRESHOLD = ControlSpec(
    "win.lockout.threshold",
    "accounts",
    "Account lockout threshold",
    f"1-{MAX_LOCKOUT_THRESHOLD} invalid attempts",
    "LOW",
    SAM_ACCOUNT_KEY,
    f"net accounts /lockoutthreshold:{MAX_LOCKOUT_THRESHOLD} /lockoutduration:15 /lockoutwindow:15",
)

_NET_ACCOUNTS_LABELS = {
    "minimum password length": "min_length",
    "lockout threshold": "lockout_threshold",
}
#: Line order of ``net accounts`` is the same in every display language.
_NET_ACCOUNTS_POSITIONS = {"min_length": 3, "lockout_threshold": 5}


def parse_net_accounts(text: str) -> dict[str, int | None]:
    """Minimum password length and lockout threshold from ``net accounts``.

    English labels are matched first; localized output falls back to line position.
    A non-numeric lockout threshold ("Never" in any language) means no lockout (0).
    """
    rows: list[tuple[str, str]] = []
    for line in text.splitlines():
        label, sep, value = line.rpartition(":")
        if sep and label.strip():
            rows.append((label.strip().lower(), value.strip()))
    found: dict[str, str] = {}
    for label, value in rows:
        for english, key in _NET_ACCOUNTS_LABELS.items():
            if label.startswith(english):
                found.setdefault(key, value)
    if len(rows) >= 8:
        for key, index in _NET_ACCOUNTS_POSITIONS.items():
            found.setdefault(key, rows[index][1])
    parsed: dict[str, int | None] = {}
    for key in ("min_length", "lockout_threshold"):
        value = found.get(key)
        if value is None:
            parsed[key] = None
        elif value.isdigit():
            parsed[key] = int(value)
        else:
            parsed[key] = 0 if key == "lockout_threshold" and value else None
    return parsed


def check_accounts(facts: dict[str, Any], limits: Limits = DEFAULT_LIMITS) -> list[CheckResult]:
    length_spec = replace(
        PASSWORD_LENGTH,
        expected=f">= {limits.password_min_length}",
        remediation=f"net accounts /minpwlen:{limits.password_min_length}",
    )
    lockout_max = limits.lockout_threshold_max
    lockout_spec = replace(
        LOCKOUT_THRESHOLD,
        expected=f"1-{lockout_max} invalid attempts",
        remediation=f"net accounts /lockoutthreshold:{lockout_max} /lockoutduration:15 "
        "/lockoutwindow:15",
    )
    os_info = _fact(facts, "os") or {}
    results: list[CheckResult] = []
    if _int(os_info.get("product_type")) == 2:
        reason = "domain controller: no local accounts"
        results += [GUEST_ACCOUNT.skip(reason), ADMIN_ACCOUNT.skip(reason)]
    else:
        accounts = {_int(a.get("rid")): a for a in _dicts(facts.get("accounts"))}
        for rid, spec in ((501, GUEST_ACCOUNT), (500, ADMIN_ACCOUNT)):
            account = accounts.get(rid)
            if account is None or not isinstance(account.get("disabled"), bool):
                results.append(spec.skip("local account list unavailable"))
                continue
            name = str(account.get("name") or f"RID {rid}")
            evidence = f"Win32_UserAccount {name} (RID {rid})"
            if account["disabled"]:
                results.append(spec.result(PASS, "disabled", evidence))
            else:
                results.append(spec.result(FAIL, "enabled", evidence))

    raw = facts.get("net_accounts")
    policy = parse_net_accounts(raw) if isinstance(raw, str) else {}
    min_length = policy.get("min_length")
    if min_length is None:
        results.append(length_spec.skip("net accounts unavailable"))
    else:
        results.append(
            length_spec.result(
                PASS if min_length >= limits.password_min_length else FAIL,
                f"{min_length} characters",
                "net accounts (local account policy)",
            )
        )
    threshold = policy.get("lockout_threshold")
    if threshold is None:
        results.append(lockout_spec.skip("net accounts unavailable"))
    elif threshold == 0:
        results.append(
            lockout_spec.result(
                FAIL, "never (no lockout)", "net accounts (local account policy)", severity="MEDIUM"
            )
        )
    else:
        results.append(
            lockout_spec.result(
                PASS if threshold <= lockout_max else FAIL,
                f"{threshold} invalid attempts",
                "net accounts (local account policy)",
            )
        )
    return results


# --------------------------------------------------------------------------------------
# Sockets and orchestration
# --------------------------------------------------------------------------------------


def parse_sockets(raw: Any) -> list[ListeningSocket]:
    """Listening TCP sockets and bound UDP endpoints below the dynamic port range."""
    sockets: set[ListeningSocket] = set()
    for row in _dicts(raw):
        protocol = str(row.get("proto") or "").lower()
        port = _int(row.get("port"))
        address = str(row.get("address") or "").split("%", 1)[0]
        if protocol not in {"tcp", "udp"} or port is None or not address:
            continue
        if protocol == "udp" and port >= EPHEMERAL_PORT_START:
            continue
        process = str(row.get("process") or "") or None
        services = [s for s in str(row.get("services") or "").split(",") if s]
        if process and services and process.lower() == "svchost":
            shown = ",".join(services[:2]) + (f",+{len(services) - 2}" if len(services) > 2 else "")
            process = f"svchost ({shown})"
        sockets.add(ListeningSocket(protocol, address, port, process, _int(row.get("pid"))))
    return sorted(sockets, key=lambda s: (s.protocol, s.port, s.address, s.process or ""))


#: Facts that fail routinely and have a fallback or an explanatory SKIP.
_QUIET_ERRORS = frozenset({"bitlocker", "av_products"})


def evaluate_windows(
    facts: dict[str, Any], *, today: date, limits: Limits = DEFAULT_LIMITS
) -> HardeningReport:
    """Evaluate every Windows control from collected facts (pure and deterministic)."""
    report = HardeningReport()
    report.checks.extend(check_firewall(facts))
    report.checks.extend(check_antivirus(facts, limits))
    report.checks.append(check_bitlocker(facts))
    report.checks.append(check_secure_boot(facts))
    report.checks.append(check_memory_integrity(facts))
    report.checks.extend(check_updates(facts, today, limits))
    report.checks.extend(check_smb(facts))
    report.checks.append(check_rdp(facts))
    report.checks.extend(check_security_settings(facts))
    report.checks.extend(check_accounts(facts, limits))
    report.os_name, report.os_version = os_description(_fact(facts, "os"))
    report.os_facts = windows_os_facts(facts)

    errors = [str(e) for e in facts.get("errors") or [] if isinstance(e, str)]
    failed_facts = {e.partition(":")[0] for e in errors}
    if "sockets" in failed_facts or "sockets" not in facts:
        report.notes.append("listening sockets not collected (Get-NetTCPConnection unavailable)")
    else:
        report.sockets = parse_sockets(facts.get("sockets"))
        report.sockets_available = True
    if facts.get("is_admin") is False:
        report.notes.append(
            "Not running as Administrator: BitLocker status comes from Explorer; run from an "
            "elevated terminal for full detail"
        )
    for error in errors:
        name, _, message = error.partition(":")
        if name in _QUIET_ERRORS or name == "sockets":
            continue
        report.notes.append(f"Windows fact '{name}' unavailable: {message.strip()[:160]}")
    return report


def run_windows_audit(
    *,
    runner: CommandRunner | None = None,
    today: date | None = None,
    limits: Limits = DEFAULT_LIMITS,
) -> HardeningReport:
    """Collect facts with PowerShell and evaluate them; never raises."""
    facts, source = collect_facts(runner)
    if facts is None:
        report = evaluate_windows({}, today=today or date.today(), limits=limits)
        report.notes.insert(0, f"Windows facts not collected ({source}): controls skipped")
        report.notes = [n for n in report.notes if not n.startswith("listening sockets")]
        return report
    return evaluate_windows(facts, today=today or date.today(), limits=limits)
