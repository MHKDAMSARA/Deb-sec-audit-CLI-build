"""Scheduled monitoring: report history, drift against a baseline, and an OS log line.

``deb-sec-audit monitor --state-dir DIR`` runs one scan and keeps its state in ``DIR``::

    baseline.json                 the known-good snapshot (first run; replace to re-baseline)
    latest.json / .html / .sarif  the newest report
    reports/<UTC time>.json       every run: report, HTML, SARIF and (after the first) drift
    history.jsonl                 one summary line per run (easy to chart or ship to a SIEM)

Each run also writes one line to the operating system's log: syslog through ``logger``
on Linux and macOS, the Application event log through ``eventcreate`` on Windows
(source ``deb-sec-audit``, event 100 when all is well, 101 for drift or critical risk).
"""

from __future__ import annotations

import json
import os
import re
import shutil
import stat
from dataclasses import asdict, dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from deb_sec_audit._utils import CommandRunner, run_command
from deb_sec_audit.drift import diff_snapshots, load_snapshot, save_snapshot
from deb_sec_audit.html_report import write_html
from deb_sec_audit.sarif import write_sarif

DEFAULT_KEEP = 30
LOG_TAG = "deb-sec-audit"
EVENT_OK, EVENT_ALERT = 100, 101


@dataclass
class RunSummary:
    """One line of ``history.jsonl``."""

    time: str
    score: float | None
    failed: int
    waived: int
    open_cves: int
    exploited: int
    critical: int
    max_r_eff: float | None
    baseline_created: bool = False
    drift: bool | None = None
    drift_counts: dict[str, int] = field(default_factory=dict)
    report: str = ""

    @property
    def alert(self) -> bool:
        return bool(self.drift or self.critical or self.exploited)

    def message(self) -> str:
        score = "n/a" if self.score is None else f"{self.score:.1f}%"
        if self.baseline_created:
            drift = "baseline created"
        elif self.drift:
            drift = "DRIFT: " + ", ".join(f"{k} {v}" for k, v in self.drift_counts.items() if v)
        else:
            drift = "no drift"
        return (
            f"deb-sec-audit: score {score}, {self.failed} failed controls, {self.open_cves} open "
            f"CVEs ({self.exploited} exploited), {self.critical} critical risks; {drift}"
        )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


#: The files of one run in ``reports/``, named after its time stamp (see :func:`_stamp`).
_RUN_FILE = re.compile(r"(\d{8}T\d{6}Z)\.(?:json|html|sarif|drift\.json)")


def _stamp(generated_at: str) -> str:
    """``2026-12-02T03:00:05+00:00`` -> ``20261202T030005Z`` (file names sort by time)."""
    moment = datetime.fromisoformat(generated_at)
    return moment.strftime("%Y%m%dT%H%M%SZ")


def _summary(report: dict[str, Any], stamp: str) -> RunSummary:
    hardening = report.get("hardening") or {}
    cve = report.get("cve") or {}
    correlation = report.get("correlation") or {}
    return RunSummary(
        time=report.get("generated_at", ""),
        score=hardening.get("score"),
        failed=hardening.get("failed", 0),
        waived=hardening.get("waived", 0),
        open_cves=cve.get("unique_cves", 0),
        exploited=len(cve.get("exploited_cves") or []),
        critical=(correlation.get("counts") or {}).get("CRITICAL", 0),
        max_r_eff=correlation.get("max_effective_score"),
        report=f"reports/{stamp}.json",
    )


def record_run(
    state_dir: Path,
    report: dict[str, Any],
    snapshot: dict[str, Any],
    sarif: dict[str, Any],
    html: str,
    *,
    keep: int = DEFAULT_KEEP,
) -> RunSummary:
    """Store one run's files, compare it with the baseline and rotate old runs."""
    if not state_dir.exists():
        # Reports list this computer's weaknesses: owner and group only (POSIX).
        state_dir.mkdir(parents=True, mode=0o750)
    reports = state_dir / "reports"
    if _is_link(reports):
        # Old runs are deleted from here: a link could point that at other files.
        raise OSError(f"{reports} is a link or junction; delete it and run again")
    reports.mkdir(parents=True, exist_ok=True, mode=0o750)
    stamp = _stamp(report["generated_at"])
    summary = _summary(report, stamp)

    (reports / f"{stamp}.json").write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    write_html(html, reports / f"{stamp}.html")
    write_sarif(sarif, reports / f"{stamp}.sarif")

    baseline_path = state_dir / "baseline.json"
    if not baseline_path.exists():
        save_snapshot(snapshot, baseline_path)
        summary.baseline_created = True
    else:
        # A damaged baseline is an error (raised as SnapshotError), never replaced
        # silently: that would hide drift.
        drift = diff_snapshots(load_snapshot(baseline_path), snapshot)
        (reports / f"{stamp}.drift.json").write_text(
            json.dumps(drift.to_dict(), indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        summary.drift = drift.has_drift
        summary.drift_counts = {
            "controls": len(drift.control_changes),
            "opened_ports": len(drift.opened_ports),
            "closed_ports": len(drift.closed_ports),
            "new_vulnerabilities": len(drift.new_vulnerabilities),
            "patched_vulnerabilities": len(drift.patched_vulnerabilities),
        }

    for suffix in ("json", "html", "sarif"):
        shutil.copyfile(reports / f"{stamp}.{suffix}", state_dir / f"latest.{suffix}")
    with (state_dir / "history.jsonl").open("a", encoding="utf-8", newline="\n") as history:
        history.write(json.dumps(summary.to_dict(), sort_keys=True) + "\n")
    rotate(reports, keep)
    return summary


def _is_link(path: Path) -> bool:
    """A symbolic link, or a Windows junction or other reparse point."""
    try:
        info = os.lstat(path)
    except OSError:
        return False
    attributes = getattr(info, "st_file_attributes", 0)
    return stat.S_ISLNK(info.st_mode) or bool(attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT)


def rotate(reports: Path, keep: int) -> list[str]:
    """Delete the files of all but the newest ``keep`` runs; returns the removed stamps.

    Only files that :func:`record_run` writes are touched (``<stamp>.json`` and the
    like), never links, so nothing else in the folder can be deleted by mistake.
    """
    runs: dict[str, list[Path]] = {}
    for path in reports.iterdir():
        match = _RUN_FILE.fullmatch(path.name)
        if match and not _is_link(path) and path.is_file():
            runs.setdefault(match.group(1), []).append(path)
    stamps = sorted(runs)
    removed = stamps[: max(0, len(stamps) - max(1, keep))]
    for stamp in removed:
        for path in runs[stamp]:
            path.unlink()
    return removed


def log_to_os(summary: RunSummary, system: str, runner: CommandRunner = run_command) -> str | None:
    """Write the summary to syslog or the Windows event log; returns a note on failure."""
    message = summary.message()
    if system == "windows":
        args = [
            "eventcreate",
            "/L",
            "APPLICATION",
            "/SO",
            LOG_TAG,
            "/T",
            "WARNING" if summary.alert else "INFORMATION",
            "/ID",
            str(EVENT_ALERT if summary.alert else EVENT_OK),
            "/D",
            message,
        ]
    else:
        priority = "user.warning" if summary.alert else "user.notice"
        args = ["logger", "-t", LOG_TAG, "-p", priority, message]
    result = runner(args)
    if result is None:
        return f"OS log not written: {args[0]} is not available"
    if not result.ok:
        detail = (result.stderr or result.stdout).strip().splitlines()[:1]
        hint = " (needs Administrator)" if system == "windows" else ""
        return f"OS log not written{hint}: {detail[0] if detail else args[0] + ' failed'}"
    return None
