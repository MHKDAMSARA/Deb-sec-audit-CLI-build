"""The self-contained HTML report: content, escaping and determinism."""

from __future__ import annotations

import re
from html.parser import HTMLParser
from typing import Any

from deb_sec_audit.html_report import render_html

EVIL = '<script>alert("x")</script>'


def report(**overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "tool": "deb-sec-audit",
        "version": "9.9.9",
        "generated_at": "2026-12-01T03:00:00+00:00",
        "host": {"hostname": "host-01.example", "os": "Windows 11 Pro 24H2 (build 26100.2605)"},
        "hardening": {
            "score": 75.0,
            "passed": 3,
            "failed": 1,
            "waived": 1,
            "skipped": 1,
            "checks": [
                {
                    "control_id": "win.rdp.nla",
                    "title": "Remote Desktop requires NLA",
                    "status": "FAIL",
                    "severity": "HIGH",
                    "expected": "NLA required",
                    "actual": "off",
                    "evidence": "UserAuthentication=0",
                    "remediation": "Set UserAuthentication=1",
                },
                {
                    "control_id": "win.bitlocker.system",
                    "title": "System drive encrypted",
                    "status": "WAIVED",
                    "severity": "HIGH",
                    "expected": "on",
                    "actual": "off",
                    "evidence": "waived until 2027-03-31: Home edition",
                    "remediation": "Turn on BitLocker",
                },
                {
                    "control_id": "win.uac.enabled",
                    "title": "UAC enabled",
                    "status": "PASS",
                    "severity": "HIGH",
                    "expected": "on",
                    "actual": "on",
                    "evidence": "EnableLUA=1",
                    "remediation": "",
                },
            ],
            "sockets": [
                {
                    "protocol": "tcp",
                    "address": "0.0.0.0",
                    "port": 445,
                    "process": "System",
                    "exposed": True,
                },
            ],
            "notes": [],
        },
        "cve": {
            "source": "msrc",
            "unique_cves": 2,
            "vulnerable_packages": 1,
            "severity_counts": {"CRITICAL": 1, "HIGH": 1, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0},
            "exploited_cves": ["CVE-2026-0002"],
            "errors": [],
            "notes": [],
            "os_patch": {
                "vendor": "Microsoft",
                "product": "Windows 11 Version 24H2 for x64-based Systems",
                "installed": "10.0.26100.2605",
                "latest": "10.0.26100.3000",
                "latest_update": "KB5000300",
                "latest_release": "2026-Nov",
                "missing_updates": ["KB5000300 (2026-Nov, build 10.0.26100.3000)"],
                "up_to_date": False,
                "supported": True,
            },
            "findings": [
                {
                    "package": "Windows SMB Server",
                    "version": "10.0.26100.2605",
                    "vulnerabilities": [
                        {
                            "id": "CVE-2026-0001",
                            "severity": "CRITICAL",
                            "cvss_score": 9.8,
                            "summary": "Windows SMB Server Remote Code Execution Vulnerability",
                            "url": "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-0001",
                            "fixed_in": "KB5000300 (build 10.0.26100.3000)",
                            "exploited": False,
                        },
                        {
                            "id": "CVE-2026-0002",
                            "severity": "HIGH",
                            "cvss_score": 7.8,
                            "summary": "Windows SMB Server Elevation of Privilege Vulnerability",
                            "url": "javascript:alert(1)",
                            "fixed_in": "",
                            "exploited": True,
                        },
                    ],
                }
            ],
        },
        "correlation": {
            "counts": {"CRITICAL": 1, "HIGH": 0, "MEDIUM": 0, "LOW": 0},
            "max_effective_score": 10.0,
            "risks": [
                {
                    "package": "Windows SMB Server",
                    "version": "10.0.26100.2605",
                    "effective_risk": "CRITICAL",
                    "effective_score": 10.0,
                    "exposure": "public",
                    "context_note": "Listens on a non-loopback interface.",
                    "cves": ["CVE-2026-0001", "CVE-2026-0002"],
                },
            ],
        },
        "policy": {
            "path": "org.toml",
            "sha256": "ab" * 32,
            "disabled_controls": ["win.accounts.guest"],
            "waived_controls": [
                {
                    "id": "win.bitlocker.system",
                    "reason": "Home edition",
                    "expires": "2027-03-31",
                    "owner": "it-team",
                }
            ],
            "waived_advisories": [],
            "expired_waivers": [],
        },
        "notes": ["Baseline saved to baseline.json"],
    }
    base.update(overrides)
    return base


class _Checker(HTMLParser):
    """Collects tags, links and script elements to prove the page is inert."""

    def __init__(self) -> None:
        super().__init__()
        self.tags: list[str] = []
        self.hrefs: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.tags.append(tag)
        self.hrefs += [v or "" for k, v in attrs if k == "href"]


def parse(page: str) -> _Checker:
    checker = _Checker()
    checker.feed(page)
    return checker


def test_report_shows_the_essentials() -> None:
    page = render_html(report())
    for text in (
        "Security audit report: host-01.example",
        "75.0%",
        "1 update(s) missing",
        "KB5000300 (2026-Nov, build 10.0.26100.3000)",
        "Install the missing Microsoft security updates",
        "Remote Desktop requires NLA",
        "Set UserAuthentication=1",
        "WAIVED",
        "Home edition",
        "Windows SMB Server",
        "CVE-2026-0001",
        "exploited",
        "Component",
        "Passed and skipped controls (1)",
        "Baseline saved to baseline.json",
        "deb-sec-audit 9.9.9",
    ):
        assert text in page, text
    assert page.startswith("<!doctype html>") and page.endswith("</html>\n")


def test_untrusted_text_is_escaped_and_only_http_links_render() -> None:
    hostile = report(
        host={"hostname": EVIL, "os": EVIL},
        notes=[EVIL],
    )
    hostile["hardening"]["checks"][0]["actual"] = EVIL
    hostile["cve"]["findings"][0]["vulnerabilities"][0]["summary"] = EVIL
    page = render_html(hostile)
    checker = parse(page)
    assert "script" not in checker.tags
    assert EVIL not in page and "&lt;script&gt;" in page
    assert all(h.startswith(("https://", "http://")) for h in checker.hrefs)
    assert "javascript:" not in page  # the bad advisory URL is shown as plain text only


def test_report_is_self_contained_and_deterministic() -> None:
    page = render_html(report())
    assert page == render_html(report())
    assert not re.search(r"<(script|link|img|iframe)\b", page)  # nothing loaded from elsewhere
    assert "@media print" in page and "prefers-color-scheme" in page


def test_linux_and_clean_reports() -> None:
    clean = report(
        cve={
            "source": "osv",
            "unique_cves": 0,
            "vulnerable_packages": 0,
            "severity_counts": {},
            "exploited_cves": [],
            "findings": [],
        },
        correlation={"counts": {}, "max_effective_score": None, "risks": []},
        policy=None,
    )
    clean["hardening"]["checks"] = [
        c for c in clean["hardening"]["checks"] if c["status"] == "PASS"
    ]
    page = render_html(clean)
    assert "Every evaluated control passes." in page
    assert "No open vulnerabilities found." in page
    assert "Nothing critical or high to fix." in page
    assert "Vulnerable packages" in page and "Operating system updates" not in page
    assert render_html(report(cve=None, correlation={}, policy=None))  # --skip-cve
