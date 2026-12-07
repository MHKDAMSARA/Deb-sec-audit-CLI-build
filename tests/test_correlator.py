from __future__ import annotations

import pytest

from deb_sec_audit.correlator import (
    FORMULA,
    W_NET,
    W_SAND,
    CorrelatedRisk,
    correlate,
    escalate,
    kernel_weight,
    rate,
    risk_score,
)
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


# ---------------------------------------------------------------- v0.2: R_eff formula


def test_weight_tables_match_specification() -> None:
    assert W_NET == {"public": 1.30, "none": 1.00, "loopback": 0.50}
    assert W_SAND == {
        "strict": 0.70,
        "partial": 1.00,
        "n/a": 1.00,
        "none": 1.25,
        "unknown": 1.25,
    }
    assert FORMULA == "R_eff = min(10.0, S_base * W_net * W_sand * W_kern)"


@pytest.mark.parametrize(
    ("ratio", "expected"),
    [(1.0, 0.85), (0.0, 1.15), (0.5, 1.0), (None, 1.0), (4 / 7, 0.979), (2 / 7, 1.064)],
)
def test_kernel_weight_scaling(ratio: float | None, expected: float) -> None:
    assert kernel_weight(ratio) == expected


@pytest.mark.parametrize(
    ("factors", "expected"),
    [
        ((5.5, 1.30, 1.25, 0.85), 7.6),  # 7.596875
        ((5.5, 1.30, 1.00, 1.00), 7.2),  # exactly 7.15 -> half-up, no float drift
        ((9.5, 0.50, 0.70, 1.15), 3.8),  # 3.82375
        ((9.5, 1.30, 1.25, 1.15), 10.0),  # 17.753... capped
        ((8.0, 1.00, 1.00, 1.00), 8.0),
        ((2.0, 0.50, 0.70, 0.85), 0.6),  # exactly 0.595 -> half-up
    ],
)
def test_risk_score_formula(factors: tuple[float, float, float, float], expected: float) -> None:
    assert risk_score(*factors) == expected


def test_reff_public_unsandboxed_daemon_is_capped() -> None:
    result = correlate(
        [finding("openssh-server", "openssh", "MEDIUM")],
        [ListeningSocket("tcp", "0.0.0.0", 22, "sshd", 812)],
        [service("ssh.service", sandboxed=False, pid=812)],
        kernel_pass_ratio=0.0,
    )
    risk = result.risks[0]
    assert (risk.base_score, risk.w_net, risk.w_sand, risk.w_kern) == (5.5, 1.30, 1.25, 1.15)
    assert risk.sandbox_level == "none"
    assert risk.effective_score == 10.0  # 10.278125 capped
    assert risk.effective_risk == "CRITICAL"
    assert risk.score_breakdown == "5.5 x 1.30 x 1.25 x 1.150 = 10.278125 (capped at 10.0) -> 10.0"
    assert "capped at 10.0" in risk.context_note
    data = risk.to_dict()
    assert data["multipliers"] == {"W_net": 1.3, "W_sand": 1.25, "W_kern": 1.15}
    assert (data["base_score"], data["effective_score"]) == (5.5, 10.0)


def test_breakdown_shows_the_exact_product_behind_the_score() -> None:
    """``8.750 -> 8.7`` looked like a rounding mistake; the exact product explains it."""
    weights = (5.5, 1.30, 1.25, kernel_weight(4 / 7))
    risk = CorrelatedRisk(
        *("openssh-server", "1", "openssh", "MEDIUM", "CRITICAL", "public", False, None),
        *((), (), (), ""),
        base_score=weights[0],
        effective_score=risk_score(*weights),
        w_net=weights[1],
        w_sand=weights[2],
        w_kern=weights[3],
    )
    assert risk.score_breakdown == "5.5 x 1.30 x 1.25 x 0.979 = 8.7498125 -> 8.7"


def test_reff_loopback_strict_sandbox() -> None:
    result = correlate(
        [finding("redis-server", "redis", "CRITICAL")],
        [ListeningSocket("tcp", "127.0.0.1", 6379, "redis-server", 900)],
        [service("redis-server.service", sandboxed=True, pid=900)],
        kernel_pass_ratio=1.0,
    )
    risk = result.risks[0]
    assert risk.sandbox_level == "strict"
    assert risk.effective_score == 2.8  # 9.5 x 0.50 x 0.70 x 0.85 = 2.82625
    assert risk.effective_risk == "LOW"


def test_reff_library_without_daemon() -> None:
    risk = correlate([finding("libssl3", "openssl", "HIGH")], [], []).risks[0]
    assert (risk.sandbox_level, risk.w_net, risk.w_sand, risk.w_kern) == ("n/a", 1.0, 1.0, 1.0)
    assert risk.effective_score == 8.0
    assert "no daemon" in risk.context_note
    assert "kernel CIS posture unknown" in risk.context_note


def test_reff_partial_sandbox() -> None:
    partial = ServiceSandbox(
        unit="nginx.service",
        load_state="loaded",
        active_state="active",
        main_pid=1001,
        no_new_privileges="yes",
        protect_system="no",
        protect_home="no",
        private_tmp="yes",
    )
    risk = correlate(
        [finding("nginx-core", "nginx", "MEDIUM")],
        [ListeningSocket("tcp", "192.0.2.10", 443, "nginx", 1001)],
        [partial],
        kernel_pass_ratio=0.5,
    ).risks[0]
    assert (risk.sandbox_level, risk.w_sand, risk.w_kern) == ("partial", 1.0, 1.0)
    assert risk.effective_score == 7.2  # 5.5 x 1.30 = 7.15 -> 7.2
    assert risk.effective_risk == "CRITICAL"  # policy tier: public and not strictly sandboxed


def test_reff_unknown_sandbox_without_systemd() -> None:
    risk = correlate(
        [finding("openssh-server", "openssh", "LOW")],
        [ListeningSocket("tcp", "0.0.0.0", 22, "sshd")],
        None,
    ).risks[0]
    assert (risk.sandbox_level, risk.w_sand) == ("unknown", 1.25)
    assert risk.effective_score == 3.3  # 2.0 x 1.30 x 1.25 = 3.25 -> half-up


def test_reff_daemon_listening_outside_its_unit() -> None:
    risk = correlate(
        [finding("openssh-server", "openssh", "LOW")],
        [ListeningSocket("tcp", "0.0.0.0", 2222, "sshd")],
        [],  # systemd available, ssh.service not active
    ).risks[0]
    assert (risk.sandbox_level, risk.w_sand) == ("none", 1.25)


def test_ranking_by_score_within_tier() -> None:
    curl = PackageFinding(
        "libcurl4",
        "7.81.0-1",
        "curl",
        "7.81.0-1",
        (Vulnerability("GENERIC-2", "HIGH", severity_source="cvss", score=8.8),),
    )
    result = correlate([finding("libssl3", "openssl", "HIGH"), curl], [], [])
    assert [(r.package, r.effective_score) for r in result.risks] == [
        ("libcurl4", 8.8),
        ("libssl3", 8.0),
    ]
    summary = result.to_dict()
    assert summary["formula"] == FORMULA
    assert summary["max_effective_score"] == 8.8
    assert summary["weights"]["W_kern"]["applied"] == 1.0
