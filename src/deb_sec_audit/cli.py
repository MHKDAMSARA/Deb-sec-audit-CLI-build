"""Command-line interface for deb-sec-audit (typer + rich).

Runs on Linux, Windows and macOS (cmd, PowerShell, Windows Terminal and POSIX
terminals). ``scan`` runs the native checks for the host it is on: Linux hardening
plus distro-aware package CVE scanning (OSV), or the Windows controls (collected with
PowerShell) plus the Windows CVE scan (Microsoft Security Update Guide), or the macOS
controls plus the macOS CVE scan (SOFA). ``diff``, SARIF, baselines and remediation
scripts work the same everywhere.
"""

from __future__ import annotations

import json
import os
import platform as pyplatform
import re
import shlex
import socket
import sys
from dataclasses import dataclass, replace
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Annotated, Any, NoReturn

import typer
from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table

from deb_sec_audit import __author__, __email__, __version__
from deb_sec_audit.banner import banner_enabled, print_banner
from deb_sec_audit.correlator import CorrelationResult, correlate, kernel_weight
from deb_sec_audit.cve_scanner import (
    CVEScanResult,
    LocalOSVCache,
    default_cache_path,
    list_installed_packages,
    parse_os_release,
    scan_packages,
)
from deb_sec_audit.drift import (
    DriftReport,
    SnapshotError,
    build_snapshot,
    diff_snapshots,
    load_snapshot,
    save_snapshot,
)
from deb_sec_audit.hardening import (
    DEFAULT_LIMITS,
    DEFAULT_PROC,
    DEFAULT_SYS,
    FAIL,
    PASS,
    SKIP,
    WAIVED,
    HardeningReport,
    run_hardening_audit,
)
from deb_sec_audit.html_report import render_html, write_html
from deb_sec_audit.macos import run_macos_audit
from deb_sec_audit.macos_cve import mac_host, scan_macos
from deb_sec_audit.monitor import DEFAULT_KEEP, log_to_os, record_run
from deb_sec_audit.os_advisories import flag_known_exploited
from deb_sec_audit.platforms import Platform, current_system, detect_platform
from deb_sec_audit.policy import (
    TEMPLATE,
    Policy,
    PolicyError,
    PolicyOutcome,
    apply_policy,
    load_policy,
)
from deb_sec_audit.remediate import write_script
from deb_sec_audit.sarif import build_sarif, write_sarif
from deb_sec_audit.schedule import (
    DEFAULT_STATE_DIR,
    ScheduleError,
    monitor_command,
)
from deb_sec_audit.schedule import generate as generate_schedule
from deb_sec_audit.windows import run_windows_audit
from deb_sec_audit.windows_cve import scan_windows, windows_host

EXIT_OK = 0
EXIT_DRIFT = 1
EXIT_CRITICAL = 2
EXIT_ERROR = 3

ADVANCED = "Advanced (lab / forensics)"
AUTHOR_LINE = f"by {__author__} <{__email__}>"

app = typer.Typer(
    name="deb-sec-audit",
    help="Deterministic host security audit for Linux, Windows and macOS: CIS-style "
    "hardening checks, distro-aware CVE scanning (Debian, Ubuntu, RHEL, Rocky, AlmaLinux, "
    "SUSE, openSUSE, Alpine and more), risk correlation and configuration drift detection.",
    epilog=f"Made {AUTHOR_LINE}",
    no_args_is_help=False,
    add_completion=False,
    pretty_exceptions_enable=False,
)

# emoji=False: text such as ":fire:" in a path or a package note is printed as it is.
out = Console(highlight=False, emoji=False)
err = Console(stderr=True, highlight=False, emoji=False)

STATUS_STYLE = {PASS: "green", FAIL: "bold red", SKIP: "dim", WAIVED: "cyan"}
STATUS_ORDER = {FAIL: 0, WAIVED: 1, PASS: 2, SKIP: 3}
SEVERITY_LABEL = {"CRITICAL": "CRIT", "HIGH": "HIGH", "MEDIUM": "MED", "LOW": "LOW"}
#: What the progress spinner says while each platform's checks run.
AUDIT_STATUS = {
    "linux": "Auditing kernel, SSH, firewall, SUID, MAC, patching, mounts, sockets, systemd...",
    "windows": "Auditing Windows firewall, Defender, BitLocker, updates, SMB, RDP, UAC, "
    "accounts, sockets (PowerShell)...",
    "darwin": "Auditing macOS FileVault, Gatekeeper, SIP, firewall, updates, sharing, "
    "accounts, sockets...",
}
SYSTEM_LABEL = {"linux": "Linux", "windows": "Windows", "darwin": "macOS"}
#: Risk-table column naming what each CVE source reports against.
FINDING_LABEL = {"osv": "Package", "msrc": "Component", "apple": "Fixed by update"}
RISK_STYLE = {
    "CRITICAL": "bold white on red",
    "HIGH": "bold red",
    "MEDIUM": "yellow",
    "LOW": "green",
    "UNKNOWN": "dim",
}

PolicyOption = Annotated[
    Path | None,
    typer.Option(
        "--policy",
        metavar="FILE",
        envvar="DEB_SEC_AUDIT_POLICY",
        help="Organisation policy (TOML): thresholds, switched-off controls and waivers "
        "with expiry dates. Create one with 'deb-sec-audit init-policy'.",
        dir_okay=False,
    ),
]
CacheOption = Annotated[
    Path | None,
    typer.Option(
        "--cache-db",
        help="SQLite cache path (default: per-OS user cache directory; "
        "env DEB_SEC_AUDIT_CACHE_DB).",
        dir_okay=False,
    ),
]


def _configure_streams() -> None:
    """Make output safe wherever the stream is not already UTF-8.

    On Windows, pipes, files and the ``NUL`` device default to a legacy code page
    (cp1252/cp437) that cannot encode the banner and table characters; ``NUL`` even
    reports ``isatty()``, so the stream encoding is checked instead. Real consoles
    already use UTF-8 and are left untouched.
    """
    for stream in (sys.stdout, sys.stderr):
        encoding = (getattr(stream, "encoding", None) or "").lower().replace("-", "")
        if encoding == "utf8":
            continue
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[union-attr]
        except (AttributeError, ValueError, OSError):
            continue


def _version_callback(value: bool) -> None:
    if value:
        out.print(f"deb-sec-audit {__version__}\n{AUTHOR_LINE}")
        raise typer.Exit()


def _show_banner(ctx: typer.Context, console: Console = out) -> None:
    disabled = bool((ctx.obj or {}).get("no_banner")) if ctx is not None else False
    if banner_enabled(console, disabled=disabled):
        print_banner(console)


@app.callback(invoke_without_command=True)
def main(
    ctx: typer.Context,
    version: Annotated[
        bool,
        typer.Option(
            "--version", callback=_version_callback, is_eager=True, help="Show version and exit."
        ),
    ] = False,
    no_banner: Annotated[
        bool,
        typer.Option(
            "--no-banner",
            help="Do not show the start-up banner (also: DEB_SEC_AUDIT_NO_BANNER=1).",
        ),
    ] = False,
) -> None:
    """deb-sec-audit command group."""
    _configure_streams()
    ctx.obj = {"no_banner": no_banner}
    if ctx.invoked_subcommand is None:
        _show_banner(ctx)
        out.print(ctx.get_help())
        raise typer.Exit()


# --------------------------------------------------------------------------------------
# scan
# --------------------------------------------------------------------------------------


@app.command()
def scan(
    ctx: typer.Context,
    offline: Annotated[
        bool,
        typer.Option(
            "--offline", help="Use only the local advisory cache (OSV, MSRC, SOFA; no network)."
        ),
    ] = False,
    skip_cve: Annotated[
        bool, typer.Option("--skip-cve", help="Skip CVE scanning (packages or OS) entirely.")
    ] = False,
    save_baseline: Annotated[
        Path | None,
        typer.Option(
            "--save-baseline",
            metavar="PATH",
            help="Write a JSON baseline snapshot.",
            dir_okay=False,
        ),
    ] = None,
    remediate_out: Annotated[
        Path | None,
        typer.Option(
            "--remediate-out",
            metavar="PATH",
            help="Write a dry-run-by-default remediation script (bash on Linux/macOS, "
            "PowerShell on Windows).",
            dir_okay=False,
        ),
    ] = None,
    sarif_out: Annotated[
        Path | None,
        typer.Option(
            "--sarif-out",
            metavar="PATH",
            help="Write findings as SARIF v2.1.0 (GitHub Code Scanning compatible).",
            dir_okay=False,
        ),
    ] = None,
    as_json: Annotated[
        bool, typer.Option("--json", help="Emit the full report as JSON on stdout.")
    ] = False,
    fail_on_critical: Annotated[
        bool,
        typer.Option(
            "--fail-on-critical",
            help=f"Exit {EXIT_CRITICAL} if any CRITICAL effective risk is found.",
        ),
    ] = False,
    sshd_t: Annotated[
        bool,
        typer.Option(
            "--sshd-t/--no-sshd-t",
            help="Prefer the effective config from 'sshd -T' when permitted (needs root); "
            "falls back to static first-match-wins parsing.",
        ),
    ] = True,
    cache_db: CacheOption = None,
    proc_root: Annotated[
        Path,
        typer.Option(
            "--proc-root",
            help="Alternate /proc tree for sysctl and mount checks.",
            file_okay=False,
            show_default=False,  # the help names it; a Path prints as \proc on Windows
            rich_help_panel=ADVANCED,
        ),
    ] = DEFAULT_PROC,
    sys_root: Annotated[
        Path,
        typer.Option(
            "--sys-root",
            help="Alternate /sys tree for AppArmor and SELinux checks.",
            file_okay=False,
            show_default=False,
            rich_help_panel=ADVANCED,
        ),
    ] = DEFAULT_SYS,
    os_release: Annotated[
        Path,
        typer.Option("--os-release", help="os-release file to read.", hidden=True),
    ] = Path("/etc/os-release"),
    policy_file: PolicyOption = None,
    html_out: Annotated[
        Path | None,
        typer.Option(
            "--html-out",
            metavar="PATH",
            help="Write a self-contained HTML report (opens offline, prints to PDF).",
            dir_okay=False,
        ),
    ] = None,
) -> None:
    """Audit hardening, scan installed packages for CVEs and correlate host risk."""
    policy = _load_policy(policy_file)
    system = current_system()
    os_info = parse_os_release(os_release) if system == "linux" else {}
    host = detect_platform(os_info, system)
    hostname = socket.gethostname()
    if not as_json:
        _show_banner(ctx)
    if not host.supported:
        _unsupported_platform(host, hostname, as_json=as_json, sarif_out=sarif_out)
        raise typer.Exit(EXIT_OK)

    outcome = _run_scan(
        host,
        hostname,
        os_info,
        offline=offline,
        skip_cve=skip_cve,
        cache_db=cache_db,
        sshd_t=sshd_t,
        proc_root=proc_root,
        sys_root=sys_root,
        policy=policy,
        console=err if as_json else out,
    )
    report = _write_outputs(
        outcome,
        save_baseline=save_baseline,
        remediate_out=remediate_out,
        sarif_out=sarif_out,
        html_out=html_out,
    )
    if as_json:
        sys.stdout.write(json.dumps(report, indent=2, sort_keys=True) + "\n")
    else:
        _render_scan(outcome)

    if fail_on_critical and outcome.correlation.has_critical:
        raise typer.Exit(EXIT_CRITICAL)


@dataclass
class ScanOutcome:
    """Everything one scan produced, before it is written anywhere."""

    host: Platform
    hostname: str
    os_info: dict[str, str]
    hardening: HardeningReport
    cve: CVEScanResult | None
    correlation: CorrelationResult
    ecosystem: str | None
    notes: list[str]
    policy: PolicyOutcome | None
    generated_at: datetime


def _today() -> date:
    """Today's date for waiver expiry (a function so tests can pin it)."""
    return date.today()


def _load_policy(path: Path | None) -> Policy | None:
    if path is None:
        return None
    try:
        return load_policy(path)
    except PolicyError as exc:
        err.print(f"[bold red]Invalid policy:[/] {escape(str(exc))}")
        raise typer.Exit(EXIT_ERROR) from exc


def _run_scan(
    host: Platform,
    hostname: str,
    os_info: dict[str, str],
    *,
    offline: bool,
    skip_cve: bool,
    cache_db: Path | None,
    sshd_t: bool,
    proc_root: Path,
    sys_root: Path,
    policy: Policy | None,
    console: Console,
) -> ScanOutcome:
    """Hardening audit, CVE scan, policy and correlation for this host."""
    limits = policy.limits if policy else DEFAULT_LIMITS
    with console.status(AUDIT_STATUS[host.system]):
        if host.system == "windows":
            hardening = run_windows_audit(limits=limits)
        elif host.system == "darwin":
            hardening = run_macos_audit(use_sshd_t=sshd_t, limits=limits)
        else:
            hardening = run_hardening_audit(
                proc_root=proc_root,
                sys_root=sys_root,
                use_sshd_t=sshd_t,
                family=host.family,
                limits=limits,
            )
    if hardening.os_name:
        host = replace(
            host,
            pretty_name=hardening.os_name,
            version_id=hardening.os_version or host.version_id,
        )

    ecosystem = host.ecosystem
    cve: CVEScanResult | None = None
    notes: list[str] = []

    if skip_cve:
        notes.append("CVE scan skipped (--skip-cve)")
    elif host.system in ("windows", "darwin"):
        cve = _scan_os_cves(
            host, hardening, offline=offline, cache_db=cache_db, console=console, notes=notes
        )
        if cve is not None:
            ecosystem = cve.ecosystem
    elif not host.ecosystems:
        name = host.pretty_name or host.distro_id or "this distribution"
        notes.append(f"OSV publishes no vulnerability data for {name}: CVE scan skipped")
    else:
        packages = list_installed_packages(manager=host.package_manager)
        if packages is None:
            notes.append(f"{host.package_manager} package inventory unavailable: CVE scan skipped")
        else:
            label = "Reading OSV cache" if offline else "Querying OSV.dev"
            with console.status(
                f"{label} for {len(packages)} packages ({', '.join(host.ecosystems)})..."
            ):
                try:
                    with LocalOSVCache(cache_db) as cache:
                        cve = scan_packages(packages, host.ecosystems, cache, offline=offline)
                        flag_known_exploited(cve, cache, offline=offline)
                except Exception as exc:  # degrade gracefully: never abort the audit
                    notes.append(f"CVE scan failed: {exc}")
            if cve is not None and cve.uncached:
                notes.append(
                    f"{cve.uncached} source packages not in cache"
                    + (" (offline mode)" if offline else "")
                )

    policy_outcome = None
    if policy is not None:
        policy_outcome = apply_policy(policy, hardening, cve, today=_today())
        notes.extend(policy_outcome.notes())

    correlation = correlate(
        cve.findings if cve else [],
        hardening.sockets,
        hardening.services if hardening.systemd_available else None,
        kernel_pass_ratio=hardening.category_pass_ratio("kernel"),
        platform=host.system,
    )
    return ScanOutcome(
        host=host,
        hostname=hostname,
        os_info=os_info,
        hardening=hardening,
        cve=cve,
        correlation=correlation,
        ecosystem=ecosystem,
        notes=notes,
        policy=policy_outcome,
        generated_at=datetime.now(UTC).replace(microsecond=0),
    )


def _snapshot(outcome: ScanOutcome) -> dict[str, Any]:
    return build_snapshot(
        outcome.hardening,
        outcome.cve,
        hostname=outcome.hostname,
        ecosystem=outcome.ecosystem,
        distro=outcome.host.distro_id,
        family=outcome.host.family,
        generated_at=outcome.generated_at,
    )


def _sarif(outcome: ScanOutcome) -> dict[str, Any]:
    return build_sarif(
        outcome.hardening,
        outcome.cve,
        outcome.correlation,
        hostname=outcome.hostname,
        ecosystem=outcome.ecosystem,
        notes=[*outcome.hardening.notes, *_cve_messages(outcome.cve), *outcome.notes],
        package_manager=outcome.host.package_manager,
        distro=outcome.host.distro_id or outcome.host.family or None,
    )


def _report(outcome: ScanOutcome) -> dict[str, Any]:
    """The ``--json`` report (also what the HTML report is rendered from)."""
    return {
        "tool": "deb-sec-audit",
        "version": __version__,
        "generated_at": outcome.generated_at.isoformat(),
        "host": {
            "hostname": outcome.hostname,
            "os": outcome.host.pretty_name or outcome.os_info.get("PRETTY_NAME"),
            "ecosystem": outcome.ecosystem,
            "platform": outcome.host.to_dict(),
        },
        "hardening": outcome.hardening.to_dict(),
        "cve": outcome.cve.to_dict() if outcome.cve else None,
        "correlation": outcome.correlation.to_dict(),
        "policy": outcome.policy.to_dict() if outcome.policy else None,
        "notes": outcome.notes,
    }


def _write_outputs(
    outcome: ScanOutcome,
    *,
    save_baseline: Path | None = None,
    remediate_out: Path | None = None,
    sarif_out: Path | None = None,
    html_out: Path | None = None,
) -> dict[str, Any]:
    """Write the requested files (their notes go into the report); returns the report."""
    notes, host, hardening, cve = outcome.notes, outcome.host, outcome.hardening, outcome.cve
    if save_baseline:
        save_snapshot(_snapshot(outcome), save_baseline)
        notes.append(f"Baseline saved to {save_baseline}")
    if remediate_out:
        write_script(
            hardening.checks,
            remediate_out,
            hardening.unexpected_suid,
            system=host.system,
            patch=cve.os_patch if cve else None,
            limits=outcome.policy.policy.limits if outcome.policy else DEFAULT_LIMITS,
            left_alone=outcome.policy.left_alone(c.control_id for c in hardening.checks)
            if outcome.policy
            else (),
        )
        if host.system == "windows":
            hint = "" if remediate_out.suffix.lower() == ".ps1" else "; save it as .ps1 to run it"
            notes.append(
                f"PowerShell remediation script written to {remediate_out} (dry-run by "
                f"default; -Apply from an elevated PowerShell{hint})"
            )
        else:
            notes.append(f"Remediation script written to {remediate_out} (dry-run by default)")
    if sarif_out:
        sarif = _sarif(outcome)
        write_sarif(sarif, sarif_out)
        notes.append(
            f"SARIF v2.1.0 written to {sarif_out} ({len(sarif['runs'][0]['results'])} results)"
        )
    if html_out:
        notes.append(f"HTML report written to {html_out}")
    report = _report(outcome)
    if html_out:
        write_html(render_html(report), html_out)
    return report


def _cve_messages(cve: CVEScanResult | None) -> list[str]:
    return [*cve.errors, *cve.notes] if cve else []


def _scan_os_cves(
    host: Platform,
    hardening: HardeningReport,
    *,
    offline: bool,
    cache_db: Path | None,
    console: Console,
    notes: list[str],
) -> CVEScanResult | None:
    """Windows (Microsoft Security Update Guide) or macOS (SOFA) OS CVE scan."""
    verb = "Reading cached" if offline else "Querying"
    if host.system == "windows":
        win_target = windows_host(hardening.os_facts)
        if win_target is None:
            notes.append("Windows CVE scan skipped: the Windows build could not be read")
            return None
        label = f"{verb} Microsoft Security Update Guide for {win_target.product}..."
    else:
        mac_target = mac_host(hardening.os_facts)
        if mac_target is None:
            notes.append("macOS CVE scan skipped: sw_vers reported no macOS version")
            return None
        label = f"{verb} macOS security releases (SOFA) for macOS {mac_target.label}..."
    with console.status(label):
        try:
            with LocalOSVCache(cache_db) as cache:
                if host.system == "windows":
                    return scan_windows(win_target, cache, offline=offline)
                return scan_macos(mac_target, cache, offline=offline)
        except Exception as exc:  # degrade gracefully: never abort the audit
            notes.append(f"CVE scan failed: {exc}")
            return None


def _unsupported_platform(
    host: Platform, hostname: str, *, as_json: bool, sarif_out: Path | None
) -> None:
    """Explain which systems are supported; emit empty JSON/SARIF for automation."""
    detail = pyplatform.platform(terse=True)
    notes = [
        f"Host security checks run on Linux, Windows and macOS; this computer runs "
        f"{host.system} ({detail}).",
        "To audit a supported server, install deb-sec-audit there and run 'deb-sec-audit scan'.",
        "Commands that work here: diff, cache-stats, clear-cache, --help, --version.",
    ]
    if sarif_out:
        empty = build_sarif(HardeningReport(), None, correlate([], [], None), hostname=hostname)
        empty["runs"][0]["invocations"][0]["toolExecutionNotifications"] = [
            {"level": "note", "message": {"text": note}} for note in notes
        ]
        write_sarif(empty, sarif_out)
    if as_json:
        payload = {
            "tool": "deb-sec-audit",
            "version": __version__,
            "host": {"hostname": hostname, "platform": host.to_dict()},
            "supported": False,
            "notes": notes,
        }
        sys.stdout.write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
        return
    body = f"[bold yellow]{escape(notes[0])}[/]\n\n" + "\n".join(
        f"  • {escape(note)}" for note in notes[1:]
    )
    out.print(Panel(body, title=f"deb-sec-audit {__version__}", expand=False))


def _render_scan(outcome: ScanOutcome) -> None:
    hostname, host, hardening = outcome.hostname, outcome.host, outcome.hardening
    cve, correlation, notes = outcome.cve, outcome.correlation, outcome.notes
    score = hardening.score
    score_txt = "n/a" if score is None else f"{score:.1f}%"
    score_style = (
        "dim" if score is None else ("green" if score >= 80 else "yellow" if score >= 60 else "red")
    )
    waived = f" / {hardening.waived} waived" if hardening.waived else ""
    counts = (
        f"({hardening.passed} pass / {hardening.failed} fail{waived} / {hardening.skipped} skipped)"
    )
    if host.system == "linux":
        kernel = hardening.category_pass_ratio("kernel")
        kernel_txt = "n/a" if kernel is None else f"{kernel:.0%}"
        ecosystems = ", ".join(host.ecosystems) or "none (CVE data unavailable)"
        summary = (
            f"[bold]Host:[/] {escape(hostname)}    "
            f"[bold]OS:[/] {escape(host.pretty_name or 'unknown')}    "
            f"[bold]Family:[/] {host.family} ({host.package_manager})\n"
            f"[bold]OSV ecosystem:[/] {escape(ecosystems)}    "
            f"[bold]Machine:[/] {escape(hardening.form_factor or 'unknown')}\n"
            f"[bold]CIS hardening score:[/] [{score_style}]{score_txt}[/]  {counts}  "
            f"[bold]Kernel CIS:[/] {kernel_txt} (W_kern {kernel_weight(kernel):.3f})"
        )
    else:
        summary = (
            f"[bold]Host:[/] {escape(hostname)}    "
            f"[bold]OS:[/] {escape(host.pretty_name or SYSTEM_LABEL[host.system])}\n"
            f"[bold]CIS-style hardening score:[/] [{score_style}]{score_txt}[/]  {counts}"
        )
    if cve is not None and cve.os_patch is not None:
        summary += "\n" + _os_patch_summary(cve)
    elif cve is not None:
        sev = cve.severity_counts()
        resolved = cve.resolution_counts
        summary += (
            f"\n[bold]Packages:[/] {cve.packages_scanned} "
            f"({resolved.get('source', 0)} source-resolved, "
            f"{resolved.get('binary', 0)} binary fallback)  "
            f"[bold]Vulnerable:[/] {len(cve.findings)}  "
            f"[bold]Advisories:[/] {cve.vulnerability_count} "
            f"(C:{sev['CRITICAL']} H:{sev['HIGH']} M:{sev['MEDIUM']} L:{sev['LOW']} "
            f"?:{sev['UNKNOWN']})  [bold]Unique CVEs:[/] {cve.unique_cves}  "
            "[bold]Exploited in the wild:[/] "
            + (f"[bold red]{len(cve.exploited_cves)}[/]" if cve.exploited_cves else "0")
            + f"  [bold]Cache:[/] {cve.cache_hits} hit / {cve.cache_misses} miss"
        )
    if outcome.policy is not None:
        summary += "\n" + _policy_summary(outcome.policy)
    out.print(Panel(summary, title=f"deb-sec-audit {__version__}", expand=False))

    checks = Table(title="Hardening controls", show_lines=False)
    checks.add_column("Status", no_wrap=True)
    checks.add_column("Control", no_wrap=True)  # ids stay whole; text columns wrap instead
    checks.add_column("Sev", no_wrap=True)
    checks.add_column("Expected", overflow="fold")
    checks.add_column("Actual", overflow="fold")
    checks.add_column("Evidence", style="dim", overflow="fold")
    for c in sorted(hardening.checks, key=lambda c: (STATUS_ORDER[c.status], c.control_id)):
        style = STATUS_STYLE[c.status]
        checks.add_row(
            f"[{style}]{c.status}[/]",
            escape(c.control_id),
            SEVERITY_LABEL.get(c.severity, c.severity[:4]),
            escape(c.expected),
            "-" if c.actual is None else escape(c.actual),
            escape(c.evidence) or "-",
        )
    out.print(checks)

    if hardening.unexpected_suid:
        out.print(
            "[bold red]Unexpected SUID/SGID binaries:[/] "
            + escape(", ".join(hardening.unexpected_suid))
        )

    if hardening.sockets:
        socks = Table(title="Listening sockets")
        for col in ("Proto", "Address", "Port", "Process", "Exposure"):
            socks.add_column(col)
        for s in hardening.sockets:
            exposure = "[red]public[/]" if s.is_exposed else "[green]loopback[/]"
            socks.add_row(
                s.protocol, escape(s.address), str(s.port), escape(s.process or "?"), exposure
            )
        out.print(socks)

    if hardening.services:
        svc = Table(title="systemd sandboxing")
        for col in (
            "Unit",
            "NoNewPrivileges",
            "ProtectSystem",
            "ProtectHome",
            "PrivateTmp",
            "Level",
        ):
            svc.add_column(col)
        level_style = {"strict": "green", "partial": "yellow", "none": "red"}
        for s in hardening.services:
            svc.add_row(
                s.unit,
                s.no_new_privileges or "-",
                s.protect_system or "-",
                s.protect_home or "-",
                s.private_tmp or "-",
                f"[{level_style[s.sandbox_level]}]{s.sandbox_level}[/]",
            )
        out.print(svc)

    if correlation.risks:
        source = cve.source if cve is not None else "osv"
        os_scan = source != "osv"  # one OS build: the version column would repeat it
        risks = Table(title="Correlated host risk (top 25)")
        for col in (
            "Risk",
            "R_eff",
            "Base",
            FINDING_LABEL.get(source, "Package"),
            "Exposure",
            "Sandbox",
            "CVEs",
            "Context",
        ):
            risks.add_column(col, overflow="fold")
        for r in correlation.risks[:25]:
            cves = ", ".join(r.cves[:3]) + (f" +{len(r.cves) - 3}" if len(r.cves) > 3 else "")
            risks.add_row(
                f"[{RISK_STYLE[r.effective_risk]}]{r.effective_risk}[/]",
                f"[bold]{r.effective_score:.1f}[/]",
                f"{r.base_score:.1f}",
                escape(r.package if os_scan else f"{r.package} {r.version}"),
                r.exposure,
                r.sandbox_level,
                cves or "-",
                escape(r.context_note),
            )
        out.print(risks)
        counts = correlation.counts()
        out.print(
            "Effective risk: "
            + "  ".join(f"[{RISK_STYLE[k]}]{k}[/]={counts[k]}" for k in reversed(list(counts)))
            + f"   max R_eff: {correlation.max_score:.1f}"
        )

    for note in [*hardening.notes, *_cve_messages(cve), *notes]:
        out.print(f"[dim]- {escape(note)}[/]")


def _policy_summary(outcome: PolicyOutcome) -> str:
    waived = len(outcome.waived_controls) + len(outcome.waived_advisories)
    parts = [f"{waived} waived", f"{len(outcome.disabled)} switched off"]
    if outcome.expired:
        parts.append(f"[bold red]{len(outcome.expired)} expired waiver(s)[/]")
    if outcome.expiring_soon:
        parts.append(f"[yellow]{len(outcome.expiring_soon)} expiring soon[/]")
    return f"[bold]Policy:[/] {escape(outcome.policy.path)}  " + ", ".join(parts)


def _os_patch_summary(cve: CVEScanResult) -> str:
    """Panel lines for a Windows/macOS scan: patch level, missing updates, OS CVEs."""
    patch = cve.os_patch
    assert patch is not None
    latest = patch.latest or "unknown"
    if patch.latest_update:
        latest += f" ({patch.latest_update}" + (
            f", {patch.latest_release})" if patch.latest_release else ")"
        )
    if not patch.determined:
        state = "[yellow]not determined[/]"
    elif patch.up_to_date:
        state = "[green]up to date[/]"
    else:
        state = f"[bold red]{len(patch.missing_updates)} update(s) missing[/]"
    if patch.supported is False:
        state += "  [bold red]no longer supported[/]"
    lines = [
        f"[bold]{escape(patch.vendor)} patch level:[/] {escape(patch.installed)}  "
        f"[bold]latest:[/] {escape(latest)}  {state}"
    ]
    if patch.missing_updates:
        shown = ", ".join(patch.missing_updates[:3])
        more = f" +{len(patch.missing_updates) - 3} more" if len(patch.missing_updates) > 3 else ""
        lines.append(f"[bold]Missing updates:[/] {escape(shown + more)}")
    sev = cve.severity_counts()
    exploited = cve.exploited_cves
    lines.append(
        f"[bold]OS CVEs not yet fixed:[/] {cve.unique_cves} "
        f"(C:{sev['CRITICAL']} H:{sev['HIGH']} M:{sev['MEDIUM']} L:{sev['LOW']} "
        f"?:{sev['UNKNOWN']})  [bold]Exploited in the wild:[/] "
        + (f"[bold red]{len(exploited)}[/]" if exploited else "0")
        + f"  [bold]Cache:[/] {cve.cache_hits} hit / {cve.cache_misses} miss"
    )
    return "\n".join(lines)


# --------------------------------------------------------------------------------------
# diff
# --------------------------------------------------------------------------------------


@app.command()
def diff(
    ctx: typer.Context,
    baseline: Annotated[Path, typer.Argument(help="Baseline snapshot JSON.")],
    current: Annotated[Path, typer.Argument(help="Current snapshot JSON.")],
    as_json: Annotated[bool, typer.Option("--json", help="Emit drift report as JSON.")] = False,
) -> None:
    """Compare two snapshots. Exit 1 if drift is detected, 0 if clean."""
    if not as_json:
        _show_banner(ctx)
    try:
        before = load_snapshot(baseline)
        after = load_snapshot(current)
    except SnapshotError as exc:
        err.print(f"[bold red]error:[/] {escape(str(exc))}")
        raise typer.Exit(EXIT_ERROR) from exc

    report = diff_snapshots(before, after)
    if as_json:
        sys.stdout.write(json.dumps(report.to_dict(), indent=2, sort_keys=True) + "\n")
    else:
        _render_drift(report)
    raise typer.Exit(EXIT_DRIFT if report.has_drift else EXIT_OK)


def _port_label(port: dict[str, Any]) -> str:
    return escape(f"{port['key']}  ({port.get('process') or '?'})")


def _vuln_label(vuln: dict[str, Any]) -> str:
    return escape(f"{vuln['package']} {vuln['id']} ({vuln['severity']})")


def _render_drift(report: DriftReport) -> None:
    if not report.has_drift:
        out.print("[bold green]No drift detected.[/]")
    else:
        out.print("[bold red]Drift detected.[/]")
    if report.score_before != report.score_after:
        out.print(f"Hardening score: {report.score_before} -> {report.score_after}")

    if report.control_changes:
        table = Table(title="Control changes")
        for col in ("Kind", "Control", "Before", "After"):
            table.add_column(col)
        kind_style = {"regressed": "bold red", "improved": "green"}
        for c in report.control_changes:
            table.add_row(
                f"[{kind_style.get(c.kind, 'yellow')}]{c.kind}[/]",
                escape(c.control_id),
                escape(f"{c.before_status or '-'} ({c.before_value})"),
                escape(f"{c.after_status or '-'} ({c.after_value})"),
            )
        out.print(table)
    for p in report.opened_ports:
        out.print(f"[red]+ port opened[/]  {_port_label(p)}")
    for p in report.closed_ports:
        out.print(f"[green]- port closed[/]  {_port_label(p)}")
    for v in report.new_vulnerabilities:
        out.print(f"[red]+ new vuln[/]     {_vuln_label(v)}")
    for v in report.patched_vulnerabilities:
        out.print(f"[green]- patched[/]      {_vuln_label(v)}")
    for note in report.notes:
        out.print(f"[dim]- {escape(note)}[/]")


# --------------------------------------------------------------------------------------
# cache management
# --------------------------------------------------------------------------------------


@app.command("cache-stats")
def cache_stats(
    ctx: typer.Context,
    cache_db: CacheOption = None,
    as_json: Annotated[bool, typer.Option("--json", help="Emit stats as JSON.")] = False,
) -> None:
    """Show local advisory cache statistics (OSV packages and Windows/macOS feeds)."""
    if not as_json:
        _show_banner(ctx)
    path = cache_db or default_cache_path()
    if not path.exists():
        if as_json:
            sys.stdout.write(json.dumps({"path": str(path), "exists": False}) + "\n")
        else:
            out.print(f"No cache at {escape(str(path))}")
        return
    with LocalOSVCache(path) as cache:
        stats = cache.stats()
    if as_json:
        sys.stdout.write(json.dumps(stats, indent=2, sort_keys=True) + "\n")
        return
    table = Table(title="Advisory cache", show_header=False)
    table.add_column("Key", style="bold")
    table.add_column("Value")
    for key, value in stats.items():
        if key == "ecosystems":
            value = ", ".join(f"{e['ecosystem']} ({e['packages']})" for e in value) or "-"
        elif key == "feeds":
            value = ", ".join(f"{f['feed']} ({f['entries']})" for f in value) or "-"
        table.add_row(key, escape(str(value)))
    out.print(table)


@app.command("clear-cache")
def clear_cache(ctx: typer.Context, cache_db: CacheOption = None) -> None:
    """Delete all cached OSV entries."""
    _show_banner(ctx)
    path = cache_db or default_cache_path()
    if not path.exists():
        out.print(f"No cache at {escape(str(path))}")
        return
    with LocalOSVCache(path) as cache:
        removed = cache.clear()
    out.print(f"Removed {removed} cached entries from {escape(str(path))}")


# --------------------------------------------------------------------------------------
# policy, monitor, schedule
# --------------------------------------------------------------------------------------

#: An argument that needs no quotes in cmd, PowerShell or a POSIX shell.
_PLAIN_ARGUMENT = re.compile(r"[\w.:\\/-]+")
#: What PowerShell still reads inside double quotes: variables, its escape character,
#: and the curly double quotes, which end the string like a straight one.
_POWERSHELL_SPECIAL = re.compile("[$`\u201c\u201d\u201e]")


def _windows_argument(argument: str) -> str:
    """``argument`` quoted for cmd and PowerShell (Windows paths cannot contain ")."""
    if _PLAIN_ARGUMENT.fullmatch(argument):
        return argument
    # Double quotes keep spaces and & as text in both shells. Inside them PowerShell
    # still reads $, ` and curly double quotes, so each gets PowerShell's escape
    # character, a backtick; cmd keeps the backtick, so there such a path fails safely.
    return '"' + _POWERSHELL_SPECIAL.sub(lambda m: "`" + m.group(0), argument) + '"'


def _command_line(system: str, *argv: str) -> str:
    """A command to copy and paste, quoted for the shell of ``system``."""
    if system != "windows":
        return shlex.join(argv)
    return " ".join(_windows_argument(a) for a in argv)


def _path_argument(path: Path, system: str) -> str:
    """``path`` for a command on ``system``; a leading - or + would read as an option."""
    text = str(path) if system == "windows" else path.as_posix()
    if text.startswith(("-", "+")):
        text = (".\\" if system == "windows" else "./") + text
    return text


#: cmd replaces %NAME% (also %NAME:~0,5% and %NAME:a=b%) with a variable in a pasted
#: command, even inside double quotes; Task Scheduler does the same in a task's command.
#: Variable names start with a letter or _, so "10% - 20%" or "50%,20%" are kept as text.
_CMD_VARIABLE = re.compile(r"%[A-Za-z_][^%\s:]*(?::[^%]*)?%")
#: A line break or another control character cannot be shown in a command to paste.
_CONTROL_CHARACTER = re.compile(r"[\x00-\x1f\x7f]")


def _windows_path_problem(shown: str) -> str | None:
    """Why ``shown`` cannot go into the printed Windows commands, or None if it can."""
    if _CONTROL_CHARACTER.search(shown):
        return "a line break or another control character cannot be shown in a command"
    if "[" in shown or "]" in shown:
        # powershell -File reads them as wildcards: "Project [2024]" can run the
        # installer in "Project 2", and no quoting prevents that.
        return "Windows PowerShell reads [ and ] in a script path as wildcards"
    if _CMD_VARIABLE.search(shown):
        return "cmd reads %NAME% in a pasted command as a variable, even inside quotes"
    if '"' in shown:  # possible in a Linux or macOS path, never in a Windows one
        return 'a command cannot keep a " in a Windows path'
    if shown.endswith("\\") and not _PLAIN_ARGUMENT.fullmatch(shown):
        # Windows reads \" as a quote that is part of the text, not as the closing one.
        return 'a final \\ in a quoted path would hide the closing "'
    return None


def _is_full_path(text: str, system: str) -> bool:
    """Whether ``text`` is an absolute path on ``system`` (a drive or a UNC share on Windows)."""
    if system == "windows":
        return re.match(r"[A-Za-z]:[\\/]|[\\/]{2}[^\\/]", text) is not None
    return text.startswith("/")


def _refuse_path(shown: str, reason: str) -> NoReturn:
    """Exit 3: ``shown`` cannot be used, because of ``reason`` (a full sentence)."""
    err.print(
        f"[bold red]{escape(f'Cannot use {shown}:')}[/] {escape(reason)}",
        soft_wrap=True,
    )
    raise typer.Exit(EXIT_ERROR)


def _write_new_file(path: Path, text: str, *, force: bool, encoding: str, newline: str) -> None:
    """Write ``path``; exit 3 if it exists (unless ``force``) or cannot be written."""
    # A path is escaped with the text after it, because escape() doubles a final "\".
    if os.path.isdir(path):
        err.print(f"[bold red]{escape(f'{path} is a folder, not a file')}[/]", soft_wrap=True)
        raise typer.Exit(EXIT_ERROR)
    if os.path.lexists(path) and not force:  # lexists: a dangling link counts as a file
        err.print(
            f"[bold red]{escape(f'{path} already exists')}[/] (use --force to replace it)",
            soft_wrap=True,
        )
        raise typer.Exit(EXIT_ERROR)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding=encoding, newline=newline)
    except OSError as exc:
        err.print(
            f"[bold red]{escape(f'Cannot write {path}:')}[/] {escape(str(exc))}", soft_wrap=True
        )
        raise typer.Exit(EXIT_ERROR) from exc


@app.command("init-policy")
def init_policy(
    path: Annotated[
        Path, typer.Argument(help="Where to write the policy template.", dir_okay=False)
    ] = Path("deb-sec-audit.toml"),
    force: Annotated[bool, typer.Option("--force", help="Overwrite an existing file.")] = False,
) -> None:
    """Write a commented policy template: thresholds, switched-off controls, waivers."""
    _write_new_file(path, TEMPLATE, force=force, encoding="utf-8", newline="\n")
    system = current_system()
    shown = _path_argument(path, system)
    run = _command_line(system, "deb-sec-audit", "scan", "--policy", shown)
    out.print(escape(f"Policy template written to {path}. Edit it, then run:"), soft_wrap=True)
    out.print(escape(f"  {run}"), soft_wrap=True)
    if system == "windows" and _CMD_VARIABLE.search(shown):
        out.print(
            "  (in PowerShell: cmd would read %NAME% in this path as a variable)",
            markup=False,
            soft_wrap=True,
        )


@app.command()
def monitor(
    ctx: typer.Context,
    state_dir: Annotated[
        Path,
        typer.Option(
            "--state-dir",
            metavar="DIR",
            help="Where reports, the baseline and history.jsonl are kept.",
            file_okay=False,
        ),
    ],
    policy_file: PolicyOption = None,
    keep: Annotated[
        int, typer.Option("--keep", min=1, help="How many runs of reports to keep.")
    ] = DEFAULT_KEEP,
    offline: Annotated[
        bool, typer.Option("--offline", help="Use only the local advisory cache.")
    ] = False,
    skip_cve: Annotated[bool, typer.Option("--skip-cve", help="Skip CVE scanning.")] = False,
    os_log: Annotated[
        bool,
        typer.Option(
            "--os-log/--no-os-log",
            help="Write a summary line to syslog or the Windows event log.",
        ),
    ] = True,
    fail_on_drift: Annotated[
        bool, typer.Option("--fail-on-drift", help=f"Exit {EXIT_DRIFT} when drift is found.")
    ] = False,
    fail_on_critical: Annotated[
        bool,
        typer.Option("--fail-on-critical", help=f"Exit {EXIT_CRITICAL} on any CRITICAL risk."),
    ] = False,
    sshd_t: Annotated[
        bool, typer.Option("--sshd-t/--no-sshd-t", help="Prefer 'sshd -T' when permitted.")
    ] = True,
    cache_db: CacheOption = None,
) -> None:
    """One scheduled scan: store reports, compare with the baseline, log a summary.

    The first run saves the baseline (the known-good state); every later run is
    diffed against it. Run it from cron, a systemd timer, launchd or Task Scheduler
    ('deb-sec-audit schedule' writes the installer).
    """
    policy = _load_policy(policy_file)
    system = current_system()
    os_info = parse_os_release(Path("/etc/os-release")) if system == "linux" else {}
    host = detect_platform(os_info, system)
    if not host.supported:
        err.print(f"[bold red]Monitoring runs on Linux, Windows and macOS, not {system}[/]")
        raise typer.Exit(EXIT_ERROR)
    outcome = _run_scan(
        host,
        socket.gethostname(),
        os_info,
        offline=offline,
        skip_cve=skip_cve,
        cache_db=cache_db,
        sshd_t=sshd_t,
        proc_root=DEFAULT_PROC,
        sys_root=DEFAULT_SYS,
        policy=policy,
        console=err,
    )
    report = _report(outcome)
    try:
        summary = record_run(
            state_dir,
            report,
            _snapshot(outcome),
            _sarif(outcome),
            render_html(report),
            keep=keep,
        )
    except (OSError, SnapshotError) as exc:
        err.print(f"[bold red]Cannot update {escape(str(state_dir))}:[/] {escape(str(exc))}")
        raise typer.Exit(EXIT_ERROR) from exc
    if os_log:
        problem = log_to_os(summary, host.system)
        if problem:
            err.print(f"[dim]- {escape(problem)}[/]")
    # One unwrapped line each: this output ends up in cron mail, journald or task history.
    out.print(escape(summary.message()), soft_wrap=True)
    out.print(f"Reports: {escape(str(state_dir / 'latest.html'))}", soft_wrap=True)
    if fail_on_critical and outcome.correlation.has_critical:
        raise typer.Exit(EXIT_CRITICAL)
    if fail_on_drift and summary.drift:
        raise typer.Exit(EXIT_DRIFT)


@app.command()
def schedule(
    at: Annotated[
        str, typer.Option("--time", metavar="HH:MM", help="Daily run time (local, 24-hour).")
    ] = "03:00",
    state_dir: Annotated[
        str | None,
        typer.Option(
            "--state-dir",
            metavar="DIR",
            help="Where the job keeps reports (default: a system directory for this OS).",
        ),
    ] = None,
    policy_file: Annotated[
        Path | None,
        typer.Option("--policy", metavar="FILE", help="Policy file the job uses.", dir_okay=False),
    ] = None,
    target: Annotated[
        str | None,
        typer.Option(
            "--for",
            metavar="OS",
            help="Generate for linux, windows or macos instead of this computer.",
        ),
    ] = None,
    out_path: Annotated[
        Path | None,
        typer.Option("--out", metavar="PATH", help="Where to write the installer.", dir_okay=False),
    ] = None,
    offline: Annotated[
        bool,
        typer.Option("--offline", help="The job uses only the local cache (air-gapped hosts)."),
    ] = False,
    skip_cve: Annotated[
        bool, typer.Option("--skip-cve", help="The job skips CVE scanning.")
    ] = False,
    force: Annotated[
        bool, typer.Option("--force", help="Replace an existing installer file.")
    ] = False,
) -> None:
    """Write a dry-run-by-default installer that runs 'monitor' every day.

    Linux: systemd timer. macOS: launchd daemon. Windows: Task Scheduler (as SYSTEM).
    """
    aliases = {"macos": "darwin", "mac": "darwin", "darwin": "darwin"}
    system = aliases.get((target or "").lower(), (target or current_system()).lower())
    if system not in DEFAULT_STATE_DIR:
        err.print("[bold red]--for must be linux, windows or macos[/]")
        raise typer.Exit(EXIT_ERROR)
    here = target is None or system == current_system()
    if policy_file is not None and here:
        _load_policy(policy_file)  # refuse to schedule a broken policy
    elif policy_file is not None:
        # The path is one on the other computer, so this one cannot read the file.
        err.print("[dim]- The job checks the policy file when it runs on that computer.[/]")
    if here and system == "windows" and sys.platform in ("cygwin", "msys"):
        err.print(
            "[bold red]Task Scheduler cannot run this Cygwin or MSYS2 Python.[/] Run "
            "schedule with a Windows Python (python.org or the Microsoft Store).",
            soft_wrap=True,
        )
        raise typer.Exit(EXIT_ERROR)
    # The job must find this exact installation, so use this interpreter when possible.
    program = [sys.executable, "-m", "deb_sec_audit"] if here else ["deb-sec-audit"]
    # The job does not start in this folder (systemd: /, Task Scheduler: System32), so
    # it gets full paths: made from this folder, or given that way for another computer.
    directory = state_dir or DEFAULT_STATE_DIR[system]
    # A path given for another computer is written in that computer's path syntax.
    policy = _path_argument(policy_file, system) if policy_file is not None else None
    if here:
        directory = os.path.abspath(directory)
        policy = str(policy_file.resolve()) if policy_file is not None else None
    for option, value in (("--state-dir", directory), ("--policy", policy)):
        if value is None:
            continue
        if _CONTROL_CHARACTER.search(value):
            _refuse_path(value, f"{option} cannot contain a line break or a control character.")
        if not here and not _is_full_path(value, system):
            _refuse_path(
                value,
                f"the job on the other computer does not start in this folder, so {option} "
                "needs a full path there.",
            )
        if system == "windows" and _CMD_VARIABLE.search(value):
            _refuse_path(value, "Task Scheduler reads %NAME% in the job's command as a variable.")
    if system == "windows" and _CMD_VARIABLE.search(program[0]):
        _refuse_path(program[0], "Task Scheduler reads %NAME% in the job's command as a variable.")
    extra = [flag for flag, on in (("--offline", offline), ("--skip-cve", skip_cve)) if on]
    try:
        name, script = generate_schedule(
            system, monitor_command(program, directory, policy, extra), at, directory
        )
    except ScheduleError as exc:
        err.print(f"[bold red]{escape(str(exc))}[/]")
        raise typer.Exit(EXIT_ERROR) from exc
    path = out_path or Path(name)
    # An installer may have been reviewed or edited before it runs as root or SYSTEM.
    if system == "windows":
        # -Apply runs in an elevated PowerShell, which opens in another folder, so the
        # commands give the full path (an installer for another computer: as given).
        shown = os.path.abspath(path) if here else _path_argument(path, system)
        problem = _windows_path_problem(shown)
        if problem:
            _refuse_path(
                shown,
                f"{problem}, so the printed command could run another script. Use --out "
                "with another path.",
            )
        _write_new_file(path, script, force=force, encoding="utf-8-sig", newline="\r\n")
        review = _command_line(
            system, "powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", shown
        )
        install = f"{review} -Apply"
    else:
        shown = _path_argument(path, system)
        if _CONTROL_CHARACTER.search(shown):
            _refuse_path(
                shown,
                "a line break or another control character cannot be shown in a command. "
                "Use --out with another path.",
            )
        _write_new_file(path, script, force=force, encoding="utf-8", newline="\n")
        review = _command_line(system, "bash", shown)  # no root needed
        install = f"sudo {review} --apply"
    # One unwrapped line each, printed as plain text, so that the commands can be copied
    # as they are (escape() would double a final backslash).
    out.print(
        f"Schedule installer written to {path}. It is dry-run by default:",
        markup=False,
        soft_wrap=True,
    )
    out.print(f"  review:  {review}", markup=False, soft_wrap=True)
    out.print(f"  install: {install}", markup=False, soft_wrap=True)


if __name__ == "__main__":  # pragma: no cover
    app()
