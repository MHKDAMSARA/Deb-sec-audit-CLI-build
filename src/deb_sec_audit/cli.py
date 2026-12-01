"""Command-line interface for deb-sec-audit (typer + rich).

Runs on Linux, Windows and macOS (cmd, PowerShell and POSIX terminals). Host
checks are Linux-only; elsewhere ``scan`` explains how to audit a Linux host or
WSL, while ``diff`` and the cache commands work everywhere.
"""

from __future__ import annotations

import json
import platform as pyplatform
import socket
import sys
from pathlib import Path
from typing import Annotated, Any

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
    DEFAULT_PROC,
    DEFAULT_SYS,
    FAIL,
    PASS,
    SKIP,
    HardeningReport,
    run_hardening_audit,
)
from deb_sec_audit.platforms import Platform, current_system, detect_platform
from deb_sec_audit.remediate import write_script
from deb_sec_audit.sarif import build_sarif, write_sarif

EXIT_OK = 0
EXIT_DRIFT = 1
EXIT_CRITICAL = 2
EXIT_ERROR = 3

ADVANCED = "Advanced (lab / forensics)"
AUTHOR_LINE = f"by {__author__} <{__email__}>"

app = typer.Typer(
    name="deb-sec-audit",
    help="Deterministic Linux hardening audit, distro-aware CVE scanning, risk correlation "
    "and configuration drift detection (Debian, Ubuntu, RHEL, Rocky, AlmaLinux, SUSE, "
    "openSUSE, Alpine and more).",
    epilog=f"Made {AUTHOR_LINE}",
    no_args_is_help=False,
    add_completion=False,
    pretty_exceptions_enable=False,
)

out = Console(highlight=False)
err = Console(stderr=True, highlight=False)

STATUS_STYLE = {PASS: "green", FAIL: "bold red", SKIP: "dim"}
RISK_STYLE = {
    "CRITICAL": "bold white on red",
    "HIGH": "bold red",
    "MEDIUM": "yellow",
    "LOW": "green",
    "UNKNOWN": "dim",
}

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
        bool, typer.Option("--offline", help="Use only the local OSV cache (no network).")
    ] = False,
    skip_cve: Annotated[
        bool, typer.Option("--skip-cve", help="Skip package CVE scanning entirely.")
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
            help="Write a dry-run-by-default remediation shell script.",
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
            rich_help_panel=ADVANCED,
        ),
    ] = DEFAULT_PROC,
    sys_root: Annotated[
        Path,
        typer.Option(
            "--sys-root",
            help="Alternate /sys tree for AppArmor and SELinux checks.",
            file_okay=False,
            rich_help_panel=ADVANCED,
        ),
    ] = DEFAULT_SYS,
    os_release: Annotated[
        Path,
        typer.Option("--os-release", help="os-release file to read.", hidden=True),
    ] = Path("/etc/os-release"),
) -> None:
    """Audit hardening, scan installed packages for CVEs and correlate host risk."""
    system = current_system()
    os_info = parse_os_release(os_release) if system == "linux" else {}
    host = detect_platform(os_info, system)
    hostname = socket.gethostname()
    if not as_json:
        _show_banner(ctx)
    if not host.supported:
        _unsupported_platform(host, hostname, as_json=as_json, sarif_out=sarif_out)
        raise typer.Exit(EXIT_OK)

    status_console = err if as_json else out
    with status_console.status(
        "Auditing kernel, SSH, firewall, SUID, MAC, patching, mounts, sockets, systemd..."
    ):
        hardening = run_hardening_audit(
            proc_root=proc_root, sys_root=sys_root, use_sshd_t=sshd_t, family=host.family
        )

    ecosystem = host.ecosystem
    cve: CVEScanResult | None = None
    notes: list[str] = []

    if skip_cve:
        notes.append("CVE scan skipped (--skip-cve)")
    elif not host.ecosystems:
        name = host.pretty_name or host.distro_id or "this distribution"
        notes.append(f"OSV publishes no vulnerability data for {name}: CVE scan skipped")
    else:
        packages = list_installed_packages(manager=host.package_manager)
        if packages is None:
            notes.append(f"{host.package_manager} package inventory unavailable: CVE scan skipped")
        else:
            label = "Reading OSV cache" if offline else "Querying OSV.dev"
            with status_console.status(
                f"{label} for {len(packages)} packages ({', '.join(host.ecosystems)})..."
            ):
                try:
                    with LocalOSVCache(cache_db) as cache:
                        cve = scan_packages(packages, host.ecosystems, cache, offline=offline)
                except Exception as exc:  # degrade gracefully: never abort the audit
                    notes.append(f"CVE scan failed: {exc}")
            if cve is not None and cve.uncached:
                notes.append(
                    f"{cve.uncached} source packages not in cache"
                    + (" (offline mode)" if offline else "")
                )

    correlation = correlate(
        cve.findings if cve else [],
        hardening.sockets,
        hardening.services if hardening.systemd_available else None,
        kernel_pass_ratio=hardening.category_pass_ratio("kernel"),
    )

    if save_baseline:
        snapshot = build_snapshot(
            hardening,
            cve,
            hostname=hostname,
            ecosystem=ecosystem,
            distro=host.distro_id,
            family=host.family,
        )
        save_snapshot(snapshot, save_baseline)
        notes.append(f"Baseline saved to {save_baseline}")
    if remediate_out:
        write_script(hardening.checks, remediate_out, hardening.unexpected_suid)
        notes.append(f"Remediation script written to {remediate_out} (dry-run by default)")
    if sarif_out:
        sarif = build_sarif(
            hardening,
            cve,
            correlation,
            hostname=hostname,
            ecosystem=ecosystem,
            notes=[*hardening.notes, *(cve.errors if cve else []), *notes],
            package_manager=host.package_manager,
            distro=host.distro_id or None,
        )
        write_sarif(sarif, sarif_out)
        notes.append(
            f"SARIF v2.1.0 written to {sarif_out} ({len(sarif['runs'][0]['results'])} results)"
        )

    if as_json:
        report: dict[str, Any] = {
            "tool": "deb-sec-audit",
            "version": __version__,
            "host": {
                "hostname": hostname,
                "os": os_info.get("PRETTY_NAME"),
                "ecosystem": ecosystem,
                "platform": host.to_dict(),
            },
            "hardening": hardening.to_dict(),
            "cve": cve.to_dict() if cve else None,
            "correlation": correlation.to_dict(),
            "notes": notes,
        }
        sys.stdout.write(json.dumps(report, indent=2, sort_keys=True) + "\n")
    else:
        _render_scan(hostname, host, hardening, cve, correlation, notes)

    if fail_on_critical and correlation.has_critical:
        raise typer.Exit(EXIT_CRITICAL)


def _unsupported_platform(
    host: Platform, hostname: str, *, as_json: bool, sarif_out: Path | None
) -> None:
    """Explain how to audit a Linux host from Windows/macOS; emit empty JSON/SARIF."""
    system_name = {"windows": "Windows", "darwin": "macOS"}.get(host.system, host.system)
    detail = pyplatform.platform(terse=True)
    notes = [
        f"Host security checks run on Linux; this computer runs {system_name} ({detail}).",
        "To audit a Linux server, install deb-sec-audit there and run 'deb-sec-audit scan'.",
    ]
    if host.system == "windows":
        notes.append(
            "To audit WSL on this PC, install it inside WSL and run: wsl deb-sec-audit scan"
        )
    notes.append("Commands that work here: diff, cache-stats, clear-cache, --help, --version.")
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


def _render_scan(
    hostname: str,
    host: Platform,
    hardening: HardeningReport,
    cve: CVEScanResult | None,
    correlation: CorrelationResult,
    notes: list[str],
) -> None:
    score = hardening.score
    score_txt = "n/a" if score is None else f"{score:.1f}%"
    score_style = (
        "dim" if score is None else ("green" if score >= 80 else "yellow" if score >= 60 else "red")
    )
    kernel = hardening.category_pass_ratio("kernel")
    kernel_txt = "n/a" if kernel is None else f"{kernel:.0%}"
    ecosystems = ", ".join(host.ecosystems) or "none (CVE data unavailable)"
    summary = (
        f"[bold]Host:[/] {escape(hostname)}    "
        f"[bold]OS:[/] {escape(host.pretty_name or 'unknown')}    "
        f"[bold]Family:[/] {host.family} ({host.package_manager})\n"
        f"[bold]OSV ecosystem:[/] {escape(ecosystems)}\n"
        f"[bold]CIS hardening score:[/] [{score_style}]{score_txt}[/]  "
        f"({hardening.passed} pass / {hardening.failed} fail / {hardening.skipped} skipped)  "
        f"[bold]Kernel CIS:[/] {kernel_txt} (W_kern {kernel_weight(kernel):.3f})"
    )
    if cve is not None:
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
            f"[bold]Cache:[/] {cve.cache_hits} hit / {cve.cache_misses} miss"
        )
    out.print(Panel(summary, title=f"deb-sec-audit {__version__}", expand=False))

    checks = Table(title="Hardening controls", show_lines=False)
    checks.add_column("Status")
    checks.add_column("Control", overflow="fold")
    checks.add_column("Sev")
    checks.add_column("Expected", overflow="fold")
    checks.add_column("Actual", overflow="fold")
    checks.add_column("Evidence", style="dim", overflow="fold")
    for c in sorted(
        hardening.checks, key=lambda c: ({FAIL: 0, PASS: 1, SKIP: 2}[c.status], c.control_id)
    ):
        style = STATUS_STYLE[c.status]
        checks.add_row(
            f"[{style}]{c.status}[/]",
            escape(c.control_id),
            c.severity[:4],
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
        risks = Table(title="Correlated host risk (top 25)")
        for col in ("Risk", "R_eff", "Base", "Package", "Exposure", "Sandbox", "CVEs", "Context"):
            risks.add_column(col, overflow="fold")
        for r in correlation.risks[:25]:
            cves = ", ".join(r.cves[:3]) + (f" +{len(r.cves) - 3}" if len(r.cves) > 3 else "")
            risks.add_row(
                f"[{RISK_STYLE[r.effective_risk]}]{r.effective_risk}[/]",
                f"[bold]{r.effective_score:.1f}[/]",
                f"{r.base_score:.1f}",
                escape(f"{r.package} {r.version}"),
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

    for note in [*hardening.notes, *(cve.errors if cve else []), *notes]:
        out.print(f"[dim]- {escape(note)}[/]")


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
    """Show local OSV cache statistics."""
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
    table = Table(title="OSV cache", show_header=False)
    table.add_column("Key", style="bold")
    table.add_column("Value")
    for key, value in stats.items():
        if key == "ecosystems":
            value = ", ".join(f"{e['ecosystem']} ({e['packages']})" for e in value) or "-"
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


if __name__ == "__main__":  # pragma: no cover
    app()
