"""SARIF v2.1.0 export for GitHub Code Scanning and other SARIF consumers.

One run is produced with:

* a rule per failed hardening control and a result per failure (unexpected
  SUID/SGID binaries get one result each), located at the ``file:line`` that set
  the observed value when known;
* a rule per OSV advisory and a result per affected binary package, located at
  ``var/lib/dpkg/status`` with the package as a logical location. Each result
  carries the policy tier, ``R_eff`` and its multipliers in ``properties``.

Paths are emitted relative to the ``ROOTPATH`` base (``file:///``) because the
audited files live on the host, not in a repository. ``security-severity`` (used
by GitHub to rank alerts) is the advisory base score, or the band midpoint of a
control's severity. The output is deterministic: rules and results are sorted
and no timestamps are embedded.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections import Counter
from collections.abc import Sequence
from pathlib import Path
from typing import Any
from urllib.parse import quote

from deb_sec_audit import __version__
from deb_sec_audit.correlator import FORMULA, CorrelationResult
from deb_sec_audit.cve_scanner import BAND_MIDPOINT, CVEScanResult, Vulnerability
from deb_sec_audit.hardening import FAIL, WAIVED, CheckResult, HardeningReport

SARIF_VERSION = "2.1.0"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
TOOL_NAME = "deb-sec-audit"
TOOL_URI = "https://github.com/MHKDAMSARA/Deb-sec-audit-CLI-build"
ROOT_BASE_ID = "ROOTPATH"
DPKG_STATUS_URI = "var/lib/dpkg/status"
#: Where each package manager records installed packages (the location of CVE results).
PACKAGE_DB_URI: dict[str, str] = {
    "dpkg": DPKG_STATUS_URI,
    "rpm": "var/lib/rpm/rpmdb.sqlite",
    "apk": "lib/apk/db/installed",
}
#: Where the OS records its own build (the location of Windows and macOS CVE results).
OS_VERSION_URI: dict[str, str] = {
    "msrc": "HKLM/SOFTWARE/Microsoft/Windows%20NT/CurrentVersion",
    "apple": "System/Library/CoreServices/SystemVersion.plist",
}
FINGERPRINT_KEY = "debSecAudit/v1"

LEVEL_FOR_SEVERITY: dict[str, str] = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
    "UNKNOWN": "warning",
}

_FALLBACK_URI: dict[str, str] = {
    "ssh": "etc/ssh/sshd_config",
    "firewall": "etc/ufw/ufw.conf",
    "privilege": "usr/bin",
    "apparmor": "sys/kernel/security/apparmor/profiles",
    "selinux": "etc/selinux/config",
    "mac": "sys/kernel/security/lsm",
    "patching": "etc/apt/apt.conf.d/20auto-upgrades",
    "filesystem": "proc/mounts",
}


def to_uri(path: str) -> str:
    """Absolute host path -> URI reference relative to ``ROOTPATH`` (``file:///``)."""
    posix = re.sub(r"^[A-Za-z]:", "", path.replace("\\", "/")).lstrip("/")
    return quote(posix, safe="/-._~")


def _fallback_uri(check: CheckResult) -> str:
    if check.category == "kernel" and check.control_id.startswith("sysctl."):
        return "proc/sys/" + check.control_id.removeprefix("sysctl.").replace(".", "/")
    if check.category == "systemd":
        unit = check.control_id.removeprefix("systemd.").rsplit(".", 1)[0]
        return f"usr/lib/systemd/system/{quote(unit, safe='-._~@')}"
    return _FALLBACK_URI.get(check.category, "etc")


def _rule_name(rule_id: str) -> str:
    words = re.split(r"[^A-Za-z0-9]+", rule_id)
    return "".join(w[:1].upper() + w[1:] for w in words if w)


def _fingerprint(*parts: str) -> str:
    return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()


def _location(uri: str, line: int, logical: dict[str, str] | None = None) -> dict[str, Any]:
    location: dict[str, Any] = {
        "physicalLocation": {
            "artifactLocation": {"uri": uri, "uriBaseId": ROOT_BASE_ID},
            "region": {"startLine": max(1, line)},
        }
    }
    if logical:
        location["logicalLocations"] = [logical]
    return location


def _clean(props: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in props.items() if v is not None}


# --------------------------------------------------------------------------------------
# Rules
# --------------------------------------------------------------------------------------


def _control_rule(check: CheckResult) -> dict[str, Any]:
    severity = check.severity if check.severity in LEVEL_FOR_SEVERITY else "MEDIUM"
    remediation = check.remediation or "See the deb-sec-audit documentation."
    return {
        "id": check.control_id,
        "name": _rule_name(check.control_id),
        "shortDescription": {"text": check.title},
        "fullDescription": {"text": f"{check.title} (expected: {check.expected})."},
        "help": {
            "text": f"Expected: {check.expected}. Remediation: {remediation}",
            "markdown": f"**Expected:** `{check.expected}`\n\n**Remediation:** {remediation}",
        },
        "helpUri": f"{TOOL_URI}#checks-performed",
        "defaultConfiguration": {"level": LEVEL_FOR_SEVERITY[severity]},
        "properties": {
            "tags": ["security", "hardening", check.category],
            "security-severity": f"{BAND_MIDPOINT[severity]:.1f}",
            "precision": "very-high",
        },
    }


def _advisory_rule(vuln: Vulnerability) -> dict[str, Any]:
    cves = ", ".join(vuln.cves)
    summary = vuln.summary or f"Security advisory {vuln.id}"
    description = f"{vuln.id}{f' ({cves})' if cves else ''}: {summary}"
    uri = vuln.url or f"https://osv.dev/vulnerability/{quote(vuln.id, safe='-._~:')}"
    if vuln.fixed_in:  # Windows KB or macOS release
        fix = f"Install {vuln.fixed_in} or any later update."
        fix_md = f"Install **{vuln.fixed_in}** or any later update."
    else:
        fix = (
            "Install the distribution security update for the affected source "
            "package: apt-get update && apt-get install --only-upgrade <package>."
        )
        fix_md = (
            "Install the distribution security update: "
            "`apt-get update && apt-get install --only-upgrade <package>`."
        )
    tags = ["security", "vulnerability", vuln.severity.lower()]
    if vuln.exploited:
        tags.append("exploited-in-the-wild")
    return {
        "id": vuln.id,
        "name": _rule_name(vuln.id),
        "shortDescription": {"text": summary},
        "fullDescription": {"text": description},
        "help": {"text": fix, "markdown": f"{description}\n\n{fix_md} Details: {uri}"},
        "helpUri": uri,
        "defaultConfiguration": {"level": LEVEL_FOR_SEVERITY[vuln.severity]},
        "properties": _clean(
            {
                "tags": tags,
                "security-severity": f"{vuln.base_score:.1f}",
                "precision": "high",
                "severitySource": vuln.severity_source,
                "cvssV3BaseScore": vuln.cvss_score,
                "cves": list(vuln.cves) or None,
                "exploited": True if vuln.exploited else None,
                "fixedIn": vuln.fixed_in or None,
            }
        ),
    }


# --------------------------------------------------------------------------------------
# Results
# --------------------------------------------------------------------------------------


def _control_results(
    report: HardeningReport, rules: dict[str, dict[str, Any]]
) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    for check in report.checks:
        if check.status not in (FAIL, WAIVED):
            continue
        rules.setdefault(check.control_id, _control_rule(check))
        severity = check.severity if check.severity in LEVEL_FOR_SEVERITY else "MEDIUM"
        properties = _clean(
            {
                "category": check.category,
                "severity": severity,
                "expected": check.expected,
                "actual": check.actual,
                "evidence": check.evidence or None,
            }
        )
        if check.control_id == "suid.unexpected" and report.unexpected_suid:
            targets = [
                (to_uri(p), 1, f"Unexpected SUID/SGID binary: {p}") for p in report.unexpected_suid
            ]
        else:
            uri = to_uri(check.location) if check.location else _fallback_uri(check)
            message = f"{check.title}: expected {check.expected}, found {check.actual}."
            if check.evidence:
                message += f" Evidence: {check.evidence}."
            targets = [(uri, check.line, message)]
        for uri, line, message in targets:
            result: dict[str, Any] = {
                "ruleId": check.control_id,
                "level": LEVEL_FOR_SEVERITY[severity],
                "message": {"text": message},
                "locations": [_location(uri, line)],
                "partialFingerprints": {FINGERPRINT_KEY: _fingerprint(check.control_id, uri)},
                "properties": properties,
            }
            if check.status == WAIVED:  # an accepted risk with an expiry date (policy file)
                result["suppressions"] = [
                    {"kind": "external", "status": "accepted", "justification": check.evidence}
                ]
            results.append(result)
    results.sort(
        key=lambda r: (
            r["ruleId"],
            r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
        )
    )
    return results


def _vulnerability_results(
    cve: CVEScanResult,
    correlation: CorrelationResult,
    ecosystem: str | None,
    rules: dict[str, dict[str, Any]],
    db_uri: str,
) -> list[dict[str, Any]]:
    findings = {(f.package, f.version): f for f in cve.findings}
    names = Counter(f.package for f in cve.findings)
    results: list[dict[str, Any]] = []
    for risk in correlation.risks:
        finding = findings.get((risk.package, risk.version))
        if finding is None:
            continue
        # Several installed versions of one name (e.g. RPM kernels) need distinct identities.
        identity = (
            finding.package
            if names[finding.package] == 1
            else f"{finding.package}@{finding.version}"
        )
        logical = {
            "name": finding.package,
            "fullyQualifiedName": f"{ecosystem or 'deb'}/{finding.package}@{finding.version}",
            "kind": "module",
        }
        for vuln in finding.vulnerabilities:
            rules.setdefault(vuln.id, _advisory_rule(vuln))
            cves = f" ({', '.join(vuln.cves)})" if vuln.cves else ""
            if finding.resolution in OS_VERSION_URI:  # the OS itself (Windows / macOS)
                affected = (
                    f"{finding.source} {finding.version} is affected by {vuln.id} "
                    f"({finding.package}: {vuln.summary or 'security vulnerability'}); "
                    f"fixed in {vuln.fixed_in or finding.source_version}."
                )
            else:
                affected = (
                    f"{finding.package} {finding.version} (source {finding.source} "
                    f"{finding.source_version}) is affected by {vuln.id}{cves}."
                )
            message = (
                f"{affected} Effective risk {risk.effective_risk}, "
                f"R_eff {risk.effective_score:.1f}. {risk.context_note}"
            )
            results.append(
                {
                    "ruleId": vuln.id,
                    "level": LEVEL_FOR_SEVERITY[risk.effective_risk],
                    "message": {"text": message},
                    "locations": [_location(db_uri, 1, logical)],
                    "partialFingerprints": {
                        FINGERPRINT_KEY: _fingerprint(vuln.id, db_uri, identity)
                    },
                    "properties": _clean(
                        {
                            "package": finding.package,
                            "version": finding.version,
                            "sourcePackage": finding.source,
                            "sourceVersion": finding.source_version,
                            "resolution": finding.resolution,
                            "ecosystem": ecosystem,
                            "advisorySeverity": vuln.severity,
                            "exploited": True if vuln.exploited else None,
                            "baseScore": vuln.base_score,
                            "packageBaseScore": risk.base_score,
                            "effectiveRisk": risk.effective_risk,
                            "effectiveScore": risk.effective_score,
                            "multipliers": risk.multipliers,
                            "exposure": risk.exposure,
                            "sandboxLevel": risk.sandbox_level,
                            "sockets": list(risk.sockets) or None,
                        }
                    ),
                }
            )
    return results


# --------------------------------------------------------------------------------------
# Document
# --------------------------------------------------------------------------------------


def build_sarif(
    hardening: HardeningReport,
    cve: CVEScanResult | None,
    correlation: CorrelationResult,
    *,
    hostname: str = "",
    ecosystem: str | None = None,
    notes: Sequence[str] = (),
    package_manager: str = "dpkg",
    distro: str | None = None,
) -> dict[str, Any]:
    """Build a SARIF v2.1.0 log (as a dict) for one scan."""
    rules: dict[str, dict[str, Any]] = {}
    results = _control_results(hardening, rules)
    if cve is not None:
        db_uri = OS_VERSION_URI.get(cve.source) or PACKAGE_DB_URI.get(
            package_manager, DPKG_STATUS_URI
        )
        results += _vulnerability_results(cve, correlation, ecosystem, rules, db_uri)

    ordered_rules = [rules[rule_id] for rule_id in sorted(rules)]
    index = {rule["id"]: i for i, rule in enumerate(ordered_rules)}
    for result in results:
        result["ruleIndex"] = index[result["ruleId"]]

    invocation: dict[str, Any] = {"executionSuccessful": True}
    if notes:
        invocation["toolExecutionNotifications"] = [
            {"level": "note", "message": {"text": note}} for note in notes
        ]
    category = re.sub(r"[^A-Za-z0-9_.-]+", "-", hostname).strip("-") or "host"
    run = {
        "tool": {
            "driver": {
                "name": TOOL_NAME,
                "version": __version__,
                "semanticVersion": __version__,
                "informationUri": TOOL_URI,
                "rules": ordered_rules,
            }
        },
        "automationDetails": {"id": f"{TOOL_NAME}/{category}/"},
        "originalUriBaseIds": {
            ROOT_BASE_ID: {
                "uri": "file:///",
                "description": {"text": "Root of the audited host's filesystem"},
            }
        },
        "columnKind": "utf16CodeUnits",
        "invocations": [invocation],
        "properties": _clean(
            {
                "hostname": hostname or None,
                "distro": distro,
                "ecosystem": ecosystem,
                "cisScore": hardening.score,
                "riskFormula": FORMULA,
                "maxEffectiveScore": correlation.max_score,
            }
        ),
        "results": results,
    }
    return {"$schema": SARIF_SCHEMA, "version": SARIF_VERSION, "runs": [run]}


def dumps_sarif(sarif: dict[str, Any]) -> str:
    return json.dumps(sarif, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def write_sarif(sarif: dict[str, Any], path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(dumps_sarif(sarif), encoding="utf-8", newline="\n")
    return path
