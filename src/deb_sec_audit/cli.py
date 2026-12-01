"""Command-line interface for deb-sec-audit (typer + rich)."""

from __future__ import annotations

import json
import socket
import sys
from pathlib import Path
from typing import Annotated, Any

import typer
from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table

from deb_sec_audit import __version__
from deb_sec_audit.correlator import CorrelationResult, correlate, kernel_weight
from deb_sec_audit.cve_scanner import (
    CVEScanResult,
    LocalOSVCache,
    default_cache_path,
    detect_ecosystem,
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
from deb_sec_audit.remediate import write_script
from deb_sec_audit.sarif import build_sarif, write_sarif

EXIT_OK = 0
EXIT_DRIFT = 1
EXIT_CRITICAL = 2
EXIT_ERROR = 3

ADVANCED = "Advanced (lab / forensics)"

app = typer.Typer(
    name="deb-sec-audit",
    help="Deterministic Debian/Ubuntu hardening audit, CVE scanning, risk correlation "
    "and configuration drift detection.",
    no_args_is_help=True,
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
        help="SQLite cache path (default: ~/.cache/deb-sec-audit/osv.db; "
        "env DEB_SEC_AUDIT_CACHE_DB).",
        dir_okay=False,
    ),
]


def _version_callback(value: bool) -> None:
    if value:
        out.print(f"deb-sec-audit {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: Annotated[
        bool,
        typer.Option(
            "--version", callback=_version_callback, is_eager=True, help="Show version and exit."
        ),
    ] = False,
) -> None:
    """deb-sec-audit command group."""


# --------------------------------------------------------------------------------------
# scan
# --------------------------------------------------------------------------------------


@app.command()
def scan(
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
            help="Alternate /sys tree for AppArmor checks.",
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
    status_console = err if as_json else out
    with status_console.status(
        "Auditing kernel, SSH, firewall, SUID, AppArmor, patching, mounts, sockets, systemd..."
    ):
        hardening = run_hardening_audit(proc_root=proc_root, sys_root=sys_root, use_sshd_t=sshd_t)

    os_info = parse_os_release(os_release)
    ecosystem = detect_ecosystem(os_info)
    cve: CVEScanResult | None = None
    notes: list[str] = []

    if skip_cve:
        notes.append("CVE scan skipped (--skip-cve)")
    elif ecosystem is None:
        notes.append("Unsupported or undetected distribution: CVE scan skipped")
    else:
        packages = list_installed_packages()
        if packages is None:
            notes.append("dpkg-query unavailable: CVE scan skipped")
        else:
            label = "Reading OSV cache" if offline else "Querying OSV.dev"
            with status_console.status(f"{label} for {len(packages)} packages ({ecosystem})..."):
                try:
                    with LocalOSVCache(cache_db) as cache:
                        cve = scan_packages(packages, ecosystem, cache, offline=offline)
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

    hostname = socket.gethostname()
    if save_baseline:
        snapshot = build_snapshot(hardening, cve, hostname=hostname, ecosystem=ecosystem)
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
            },
            "hardening": hardening.to_dict(),
            "cve": cve.to_dict() if cve else None,
            "correlation": correlation.to_dict(),
            "notes": notes,
        }
        sys.stdout.write(json.dumps(report, indent=2, sort_keys=True) + "\n")
    else:
        _render_scan(hostname, os_info, ecosystem, hardening, cve, correlation, notes)

    if fail_on_critical and correlation.has_critical:
        raise typer.Exit(EXIT_CRITICAL)


def _render_scan(
    hostname: str,
    os_info: dict[str, str],
    ecosystem: str | None,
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
    summary = (
        f"[bold]Host:[/] {escape(hostname)}    "
        f"[bold]OS:[/] {escape(os_info.get('PRETTY_NAME', 'unknown'))}    "
        f"[bold]Ecosystem:[/] {ecosystem or 'n/a'}\n"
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
    baseline: Annotated[Path, typer.Argument(help="Baseline snapshot JSON.")],
    current: Annotated[Path, typer.Argument(help="Current snapshot JSON.")],
    as_json: Annotated[bool, typer.Option("--json", help="Emit drift report as JSON.")] = False,
) -> None:
    """Compare two snapshots. Exit 1 if drift is detected, 0 if clean."""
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
    cache_db: CacheOption = None,
    as_json: Annotated[bool, typer.Option("--json", help="Emit stats as JSON.")] = False,
) -> None:
    """Show local OSV cache statistics."""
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
def clear_cache(cache_db: CacheOption = None) -> None:
    """Delete all cached OSV entries."""
    path = cache_db or default_cache_path()
    if not path.exists():
        out.print(f"No cache at {escape(str(path))}")
        return
    with LocalOSVCache(path) as cache:
        removed = cache.clear()
    out.print(f"Removed {removed} cached entries from {escape(str(path))}")


if __name__ == "__main__":  # pragma: no cover
    app()
