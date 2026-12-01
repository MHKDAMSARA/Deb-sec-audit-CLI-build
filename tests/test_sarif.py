"""SARIF v2.1.0 export: structure, GitHub Code Scanning constraints and determinism."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from typer.testing import CliRunner

from deb_sec_audit.cli import app
from deb_sec_audit.correlator import correlate
from deb_sec_audit.cve_scanner import CVEScanResult, PackageFinding, Vulnerability
from deb_sec_audit.hardening import (
    FAIL,
    PASS,
    SKIP,
    CheckResult,
    HardeningReport,
    ListeningSocket,
    ServiceSandbox,
)
from deb_sec_audit.sarif import (
    FINGERPRINT_KEY,
    ROOT_BASE_ID,
    SARIF_VERSION,
    build_sarif,
    dumps_sarif,
    to_uri,
    write_sarif,
)

LEVELS = {"none", "note", "warning", "error"}


def assert_valid_sarif(doc: dict[str, Any]) -> None:
    """Check the SARIF 2.1.0 / GitHub Code Scanning requirements this tool relies on."""
    assert doc["version"] == SARIF_VERSION
    assert doc["$schema"].endswith("sarif-2.1.0.json")
    assert len(doc["runs"]) == 1
    run = doc["runs"][0]
    driver = run["tool"]["driver"]
    assert driver["name"] == "deb-sec-audit"
    assert driver["version"] and driver["informationUri"].startswith("https://")
    rules = driver["rules"]
    rule_ids = [r["id"] for r in rules]
    assert rule_ids == sorted(set(rule_ids)), "rule ids must be unique and sorted"
    for rule in rules:
        assert rule["shortDescription"]["text"]
        assert rule["fullDescription"]["text"]
        assert rule["defaultConfiguration"]["level"] in LEVELS
        severity = rule["properties"]["security-severity"]
        assert isinstance(severity, str) and 0.0 <= float(severity) <= 10.0
        assert len(rule["properties"]["tags"]) <= 20
        assert rule["helpUri"].startswith("https://")
    assert run["originalUriBaseIds"][ROOT_BASE_ID]["uri"].endswith("/")
    assert run["automationDetails"]["id"].endswith("/")
    assert run["invocations"][0]["executionSuccessful"] is True
    fingerprints = set()
    for result in run["results"]:
        assert result["ruleId"] in rule_ids
        assert rules[result["ruleIndex"]]["id"] == result["ruleId"]
        assert result["level"] in LEVELS
        assert result["message"]["text"].strip()
        assert result["locations"], "GitHub needs at least one location"
        physical = result["locations"][0]["physicalLocation"]
        uri = physical["artifactLocation"]["uri"]
        assert uri and not uri.startswith("/") and "://" not in uri and " " not in uri
        assert ":" not in uri.split("/")[0], "first segment must not look like a scheme"
        assert physical["artifactLocation"]["uriBaseId"] == ROOT_BASE_ID
        assert physical["region"]["startLine"] >= 1
        fingerprint = result["partialFingerprints"][FINGERPRINT_KEY]
        assert len(fingerprint) == 64
        fingerprints.add((result["ruleId"], fingerprint))
    assert len(fingerprints) == len(run["results"]), "fingerprints must be unique per rule"
    json.dumps(doc)  # serialisable


def sample_scan() -> tuple[HardeningReport, CVEScanResult]:
    hardening = HardeningReport(
        checks=[
            CheckResult(
                "ssh.PasswordAuthentication",
                "ssh",
                "sshd PasswordAuthentication",
                "no",
                "yes",
                FAIL,
                "Set 'PasswordAuthentication no' in sshd_config",
                "HIGH",
                "/etc/ssh/sshd_config.d/50-cloud.conf:1",
                "/etc/ssh/sshd_config.d/50-cloud.conf",
                1,
            ),
            CheckResult(
                "sysctl.kernel.randomize_va_space",
                "kernel",
                "Full ASLR enabled",
                "2",
                "0",
                FAIL,
                "sysctl -w kernel.randomize_va_space=2",
                "HIGH",
                "/proc/sys/kernel/randomize_va_space",
                "/proc/sys/kernel/randomize_va_space",
                1,
            ),
            CheckResult(
                "systemd.ssh.service.NoNewPrivileges",
                "systemd",
                "ssh.service NoNewPrivileges",
                "yes",
                "no",
                FAIL,
                severity="MEDIUM",
            ),
            CheckResult(
                "suid.unexpected",
                "privilege",
                "No unexpected SUID/SGID binaries",
                "0 unexpected",
                "2 unexpected",
                FAIL,
                severity="HIGH",
            ),
            CheckResult(
                "mount./tmp.noexec",
                "filesystem",
                "/tmp mounted with noexec",
                "set",
                "missing",
                FAIL,
                severity="MEDIUM",
                location="/proc/mounts",
                line=4,
            ),
            CheckResult("ssh.PermitRootLogin", "ssh", "sshd PermitRootLogin", "no", "no", PASS),
            CheckResult("apparmor.enforce", "apparmor", "AppArmor", "x", None, SKIP),
        ],
        sockets=[ListeningSocket("tcp", "0.0.0.0", 22, "sshd", 812)],
        services=[
            ServiceSandbox("ssh.service", "loaded", "active", 812, "no", "no", "no", "no"),
        ],
        unexpected_suid=["/usr/bin/zz-helper", "/usr/local/bin/lab tool"],
        systemd_available=True,
    )
    cve = CVEScanResult(
        ecosystem="Ubuntu:22.04:LTS",
        packages_scanned=3,
        findings=[
            PackageFinding(
                "openssh-server",
                "1:8.9p1-3ubuntu0.6",
                "openssh",
                "1:8.9p1-3ubuntu0.6",
                (
                    Vulnerability(
                        "UBUNTU-CVE-2024-0001",
                        "MEDIUM",
                        ("CVE-2024-0001",),
                        "Generic test advisory",
                        severity_source="distro",
                        cvss_score=9.8,
                    ),
                    Vulnerability("USN-0001-1", "MEDIUM", ("CVE-2024-0001",), "Notice"),
                ),
            ),
            PackageFinding(
                "libssl3",
                "3.0.2-0ubuntu1.15",
                "openssl",
                "3.0.2-0ubuntu1.15",
                (Vulnerability("UBUNTU-CVE-2024-0002", "HIGH", ("CVE-2024-0002",)),),
            ),
        ],
    )
    return hardening, cve


def build(hostname: str = "host-01.example") -> dict[str, Any]:
    hardening, cve = sample_scan()
    correlation = correlate(
        cve.findings, hardening.sockets, hardening.services, kernel_pass_ratio=0.0
    )
    return build_sarif(
        hardening,
        cve,
        correlation,
        hostname=hostname,
        ecosystem=cve.ecosystem,
        notes=["ss unavailable: listening sockets not collected"],
    )


def results_for(doc: dict[str, Any], rule_id: str) -> list[dict[str, Any]]:
    return [r for r in doc["runs"][0]["results"] if r["ruleId"] == rule_id]


def test_sarif_document_is_valid() -> None:
    doc = build()
    assert_valid_sarif(doc)
    run = doc["runs"][0]
    # 5 failed controls (SUID expands to 2) + 3 advisory/package pairs; PASS/SKIP excluded
    assert len(run["results"]) == 6 + 3
    assert not results_for(doc, "ssh.PermitRootLogin")
    assert not results_for(doc, "apparmor.enforce")
    assert run["automationDetails"]["id"] == "deb-sec-audit/host-01.example/"
    notifications = run["invocations"][0]["toolExecutionNotifications"]
    assert notifications[0]["message"]["text"].startswith("ss unavailable")


def test_control_locations_use_provenance() -> None:
    doc = build()
    [ssh] = results_for(doc, "ssh.PasswordAuthentication")
    physical = ssh["locations"][0]["physicalLocation"]
    assert physical["artifactLocation"]["uri"] == "etc/ssh/sshd_config.d/50-cloud.conf"
    assert physical["region"]["startLine"] == 1
    assert ssh["level"] == "error"
    [systemd] = results_for(doc, "systemd.ssh.service.NoNewPrivileges")
    fallback = systemd["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    assert fallback == "usr/lib/systemd/system/ssh.service"
    suid_uris = [
        r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        for r in results_for(doc, "suid.unexpected")
    ]
    assert suid_uris == ["usr/bin/zz-helper", "usr/local/bin/lab%20tool"]


def test_vulnerability_results_carry_effective_risk() -> None:
    doc = build()
    [result] = [
        r
        for r in results_for(doc, "UBUNTU-CVE-2024-0001")
        if r["properties"]["package"] == "openssh-server"
    ]
    props = result["properties"]
    assert props["effectiveRisk"] == "CRITICAL"  # public + unsandboxed
    assert props["multipliers"] == {"W_net": 1.3, "W_sand": 1.25, "W_kern": 1.15}
    assert props["effectiveScore"] == 10.0
    assert props["sourcePackage"] == "openssh"
    assert result["level"] == "error"
    logical = result["locations"][0]["logicalLocations"][0]
    assert logical["fullyQualifiedName"] == "Ubuntu:22.04:LTS/openssh-server@1:8.9p1-3ubuntu0.6"
    rules = {r["id"]: r for r in doc["runs"][0]["tool"]["driver"]["rules"]}
    advisory = rules["UBUNTU-CVE-2024-0001"]
    assert advisory["properties"]["security-severity"] == "5.5"  # distro label midpoint
    assert advisory["properties"]["cvssV3BaseScore"] == 9.8
    assert advisory["helpUri"] == "https://osv.dev/vulnerability/UBUNTU-CVE-2024-0001"
    assert rules["sysctl.kernel.randomize_va_space"]["properties"]["security-severity"] == "8.0"


def test_sarif_is_deterministic(tmp_path: Path) -> None:
    first = write_sarif(build(), tmp_path / "a.sarif").read_bytes()
    second = write_sarif(build(), tmp_path / "b.sarif").read_bytes()
    assert first == second
    assert b"\r\n" not in first
    assert dumps_sarif(build()).encode() == first


def test_empty_scan_is_valid() -> None:
    doc = build_sarif(HardeningReport(), None, correlate([], [], None))
    assert_valid_sarif(doc)
    assert doc["runs"][0]["results"] == []
    assert doc["runs"][0]["automationDetails"]["id"] == "deb-sec-audit/host/"


def test_to_uri_normalises_host_paths() -> None:
    assert to_uri("/etc/ssh/sshd_config") == "etc/ssh/sshd_config"
    assert to_uri("/mnt/lab data/x.conf") == "mnt/lab%20data/x.conf"
    assert to_uri("C:\\lab\\proc\\mounts") == "lab/proc/mounts"


def test_cli_writes_valid_sarif(tmp_path: Path, monkeypatch) -> None:
    import deb_sec_audit.cli as cli_module

    monkeypatch.setattr(cli_module, "current_system", lambda: "linux")  # Linux path everywhere
    out = tmp_path / "report.sarif"
    result = CliRunner().invoke(
        app,
        [
            "scan",
            "--skip-cve",
            "--no-sshd-t",
            "--proc-root",
            str(tmp_path / "proc"),
            "--sys-root",
            str(tmp_path / "sys"),
            "--sarif-out",
            str(out),
            "--json",
        ],
    )
    assert result.exit_code == 0, result.output
    assert_valid_sarif(json.loads(out.read_text(encoding="utf-8")))
