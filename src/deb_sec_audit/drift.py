"""Baseline snapshots and configuration drift detection.

Snapshots are canonical JSON (sorted keys, sorted collections, 2-space indent),
so two scans of an unchanged host produce byte-identical ``controls``,
``listening`` and ``vulnerabilities`` sections.
"""

from __future__ import annotations

import json
from collections import Counter
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from deb_sec_audit import __version__
from deb_sec_audit.cve_scanner import CVEScanResult
from deb_sec_audit.hardening import HardeningReport

SCHEMA_VERSION = 1


class SnapshotError(ValueError):
    """Raised when a snapshot file is missing, unreadable or malformed."""


def build_snapshot(
    hardening: HardeningReport,
    cve: CVEScanResult | None,
    *,
    hostname: str = "",
    ecosystem: str | None = None,
    distro: str | None = None,
    family: str | None = None,
    generated_at: datetime | None = None,
) -> dict[str, Any]:
    controls = {
        c.control_id: {"status": c.status, "actual": c.actual, "expected": c.expected}
        for c in hardening.checks
    }
    listening = {
        s.key: {"protocol": s.protocol, "address": s.address, "port": s.port, "process": s.process}
        for s in hardening.sockets
    }
    vulnerabilities: dict[str, dict[str, Any]] = {}
    if cve is not None:
        names = Counter(f.package for f in cve.findings)
        for finding in cve.findings:
            # Several installed versions of one name (e.g. RPM kernels) get versioned keys.
            label = (
                finding.package
                if names[finding.package] == 1
                else f"{finding.package}@{finding.version}"
            )
            for vuln in finding.vulnerabilities:
                vulnerabilities[f"{label}::{vuln.id}"] = {
                    "package": finding.package,
                    "version": finding.version,
                    "id": vuln.id,
                    "severity": vuln.severity,
                    "cves": list(vuln.cves),
                }
    timestamp = (generated_at or datetime.now(UTC)).replace(microsecond=0)
    return {
        "schema_version": SCHEMA_VERSION,
        "tool_version": __version__,
        "generated_at": timestamp.isoformat(),
        "host": {
            "hostname": hostname,
            "ecosystem": ecosystem,
            "distro": distro,
            "family": family,
        },
        "score": hardening.score,
        "cve_scanned": cve is not None and cve.uncached == 0 and not cve.errors,
        "controls": controls,
        "listening": listening,
        "vulnerabilities": vulnerabilities,
    }


def dumps_snapshot(snapshot: dict[str, Any]) -> str:
    return json.dumps(snapshot, sort_keys=True, indent=2, ensure_ascii=False) + "\n"


def save_snapshot(snapshot: dict[str, Any], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(dumps_snapshot(snapshot), encoding="utf-8", newline="\n")


def load_snapshot(path: Path) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise SnapshotError(f"cannot read {path}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise SnapshotError(f"{path} is not valid JSON: {exc}") from exc
    if not isinstance(data, dict) or data.get("schema_version") != SCHEMA_VERSION:
        raise SnapshotError(f"{path} is not a deb-sec-audit snapshot (schema v{SCHEMA_VERSION})")
    for section in ("controls", "listening", "vulnerabilities"):
        if not isinstance(data.get(section), dict):
            raise SnapshotError(f"{path}: missing or invalid '{section}' section")
    return data


# --------------------------------------------------------------------------------------
# Diff
# --------------------------------------------------------------------------------------


@dataclass(frozen=True)
class ControlChange:
    control_id: str
    before_status: str | None
    after_status: str | None
    before_value: str | None
    after_value: str | None

    @property
    def kind(self) -> str:
        if self.before_status is None:
            return "added"
        if self.after_status is None:
            return "removed"
        if self.before_status == "PASS" and self.after_status == "FAIL":
            return "regressed"
        if self.before_status == "FAIL" and self.after_status == "PASS":
            return "improved"
        return "changed"

    def to_dict(self) -> dict[str, Any]:
        return {
            "control_id": self.control_id,
            "kind": self.kind,
            "before_status": self.before_status,
            "after_status": self.after_status,
            "before_value": self.before_value,
            "after_value": self.after_value,
        }


@dataclass
class DriftReport:
    control_changes: list[ControlChange] = field(default_factory=list)
    opened_ports: list[dict[str, Any]] = field(default_factory=list)
    closed_ports: list[dict[str, Any]] = field(default_factory=list)
    new_vulnerabilities: list[dict[str, Any]] = field(default_factory=list)
    patched_vulnerabilities: list[dict[str, Any]] = field(default_factory=list)
    score_before: float | None = None
    score_after: float | None = None
    notes: list[str] = field(default_factory=list)

    @property
    def has_drift(self) -> bool:
        return bool(
            self.control_changes
            or self.opened_ports
            or self.closed_ports
            or self.new_vulnerabilities
            or self.patched_vulnerabilities
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "drift": self.has_drift,
            "score_before": self.score_before,
            "score_after": self.score_after,
            "control_changes": [c.to_dict() for c in self.control_changes],
            "opened_ports": self.opened_ports,
            "closed_ports": self.closed_ports,
            "new_vulnerabilities": self.new_vulnerabilities,
            "patched_vulnerabilities": self.patched_vulnerabilities,
            "notes": self.notes,
        }


def diff_snapshots(baseline: dict[str, Any], current: dict[str, Any]) -> DriftReport:
    """Compare two snapshots; metadata (timestamps, hostname) is ignored."""
    report = DriftReport(score_before=baseline.get("score"), score_after=current.get("score"))

    before_c: dict[str, Any] = baseline["controls"]
    after_c: dict[str, Any] = current["controls"]
    for cid in sorted(before_c.keys() | after_c.keys()):
        b, a = before_c.get(cid), after_c.get(cid)
        b_status, a_status = (b or {}).get("status"), (a or {}).get("status")
        b_val, a_val = (b or {}).get("actual"), (a or {}).get("actual")
        # A control that is skipped on one side (e.g. tool unavailable) is not drift.
        if b is not None and a is not None and "SKIP" in (b_status, a_status):
            continue
        if b_status != a_status or b_val != a_val:
            report.control_changes.append(ControlChange(cid, b_status, a_status, b_val, a_val))

    before_l: dict[str, Any] = baseline["listening"]
    after_l: dict[str, Any] = current["listening"]
    report.opened_ports = [{"key": k, **after_l[k]} for k in sorted(after_l.keys() - before_l)]
    report.closed_ports = [{"key": k, **before_l[k]} for k in sorted(before_l.keys() - after_l)]

    if baseline.get("cve_scanned") and current.get("cve_scanned"):
        before_v: dict[str, Any] = baseline["vulnerabilities"]
        after_v: dict[str, Any] = current["vulnerabilities"]
        report.new_vulnerabilities = [after_v[k] for k in sorted(after_v.keys() - before_v)]
        report.patched_vulnerabilities = [before_v[k] for k in sorted(before_v.keys() - after_v)]
    else:
        report.notes.append(
            "CVE comparison skipped: at least one snapshot lacks a complete CVE scan"
        )
    return report
