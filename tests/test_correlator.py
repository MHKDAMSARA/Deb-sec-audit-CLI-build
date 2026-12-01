from __future__ import annotations

import pytest

from deb_sec_audit.correlator import correlate, escalate, rate
from deb_sec_audit.cve_scanner import PackageFinding, Vulnerability
from deb_sec_audit.hardening import ListeningSocket, ServiceSandbox


def finding(package: str, source: str, severity: str) -> PackageFinding:
    return PackageFinding(
        package=package,
        version="1.0-1",
        source=source,
        source_version="1.0-1",
        vulnerabilities=(
            Vulnerability(id=f"TEST-{package}", severity=severity, cves=("CVE-2024-0001",)),
        ),
    )


def service(unit: str, *, sandboxed: bool, pid: int | None = None) -> ServiceSandbox:
    return ServiceSandbox(
        unit=unit,
        load_state="loaded",
        active_state="active",
        main_pid=pid,
        no_new_privileges="yes" if sandboxed else "no",
        protect_system="strict" if sandboxed else "no",
        protect_home="yes" if sandboxed else "no",
        private_tmp="yes" if sandboxed else "no",
    )


@pytest.mark.parametrize(
    ("severity", "exposure", "sandboxed", "expected"),
    [
        ("LOW", "public", False, "CRITICAL"),
        ("MEDIUM", "public", None, "CRITICAL"),
        ("MEDIUM", "public", True, "HIGH"),
        ("HIGH", "public", True, "CRITICAL"),
        ("CRITICAL", "public", True, "CRITICAL"),
        ("CRITICAL", "loopback", True, "LOW"),
        ("HIGH", "loopback", False, "HIGH"),
        ("HIGH", "none", None, "HIGH"),
        ("UNKNOWN", "none", None, "MEDIUM"),
    ],
)
def test_rate_matrix(severity: str, exposure: str, sandboxed: bool | None, expected: str) -> None:
    effective, note = rate(severity, exposure, sandboxed)
    assert effective == expected
    assert note


def test_escalate_caps_at_critical() -> None:
    assert escalate("LOW") == "MEDIUM"
    assert escalate("CRITICAL") == "CRITICAL"


def test_public_unsandboxed_ssh_is_critical() -> None:
    result = correlate(
        [finding("openssh-server", "openssh", "MEDIUM")],
        [ListeningSocket("tcp", "0.0.0.0", 22, "sshd", 812)],
        [service("ssh.service", sandboxed=False, pid=812)],
    )
    risk = result.risks[0]
    assert risk.effective_risk == "CRITICAL"
    assert risk.exposure == "public"
    assert risk.sandboxed is False
    assert risk.sockets == ("tcp/0.0.0.0:22",)
    assert "non-loopback" in risk.context_note
    assert result.has_critical


def test_public_sandboxed_nginx_escalates_one_tier() -> None:
    result = correlate(
        [finding("nginx-core", "nginx", "MEDIUM")],
        [ListeningSocket("tcp", "192.0.2.10", 443, "nginx", 1001)],
        [service("nginx.service", sandboxed=True, pid=1001)],
    )
    assert result.risks[0].effective_risk == "HIGH"
    assert "one tier" in result.risks[0].context_note


def test_loopback_sandboxed_redis_downgraded() -> None:
    result = correlate(
        [finding("redis-server", "redis", "CRITICAL")],
        [ListeningSocket("tcp", "127.0.0.1", 6379, "redis-server", 900)],
        [service("redis-server.service", sandboxed=True, pid=900)],
    )
    risk = result.risks[0]
    assert risk.effective_risk == "LOW"
    assert risk.exposure == "loopback"
    assert "Downgraded to LOW" in risk.context_note


def test_ipv6_loopback_postgres() -> None:
    result = correlate(
        [finding("postgresql-16", "postgresql-16", "HIGH")],
        [ListeningSocket("tcp", "::1", 5432, "postgres", 700)],
        [service("postgresql.service", sandboxed=True)],
    )
    assert result.risks[0].effective_risk == "LOW"


def test_mixed_bind_counts_as_public() -> None:
    result = correlate(
        [finding("openssh-server", "openssh", "LOW")],
        [ListeningSocket("tcp", "127.0.0.1", 22, "sshd"), ListeningSocket("tcp", "::", 22, "sshd")],
        [service("ssh.service", sandboxed=True)],
    )
    assert result.risks[0].exposure == "public"
    assert result.risks[0].effective_risk == "MEDIUM"


def test_library_without_socket_keeps_advisory_severity() -> None:
    result = correlate(
        [finding("libssl3", "openssl", "HIGH")], [ListeningSocket("tcp", "0.0.0.0", 22, "sshd")], []
    )
    risk = result.risks[0]
    assert risk.effective_risk == "HIGH"
    assert risk.exposure == "none"
    assert risk.unit is None


def test_systemd_unavailable_means_unknown_sandbox() -> None:
    result = correlate(
        [finding("openssh-server", "openssh", "LOW")],
        [ListeningSocket("tcp", "0.0.0.0", 22, "sshd")],
        None,
    )
    assert result.risks[0].sandboxed is None
    assert result.risks[0].effective_risk == "CRITICAL"


def test_results_sorted_by_risk() -> None:
    result = correlate(
        [
            finding("aaa", "aaa", "LOW"),
            finding("libssl3", "openssl", "HIGH"),
            finding("openssh-server", "openssh", "LOW"),
        ],
        [ListeningSocket("tcp", "0.0.0.0", 22, "sshd")],
        [],
    )
    assert [r.effective_risk for r in result.risks] == ["CRITICAL", "HIGH", "LOW"]
    assert result.counts() == {"LOW": 1, "MEDIUM": 0, "HIGH": 1, "CRITICAL": 1}
