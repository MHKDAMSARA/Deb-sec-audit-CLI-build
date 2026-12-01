"""Context-aware host risk correlator.

Joins vulnerable packages (from :mod:`cve_scanner`) with listening sockets and
systemd sandboxing (from :mod:`hardening`) to compute an ``effective_risk``.

Rules (applied in order, all deterministic):

1. Exposed (non-loopback bind) **and** not sandboxed -> ``CRITICAL``.
2. Exposed **and** sandboxed -> advisory severity raised by one tier.
3. Loopback-only **and** sandboxed -> ``LOW``.
4. Loopback-only, not sandboxed -> advisory severity unchanged.
5. No attributed listening socket -> advisory severity unchanged.

``UNKNOWN`` advisory severity is treated as ``MEDIUM`` for rating purposes.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from fnmatch import fnmatch
from typing import Any

from deb_sec_audit.cve_scanner import PackageFinding
from deb_sec_audit.hardening import ListeningSocket, ServiceSandbox

RISK_LEVELS: tuple[str, ...] = ("LOW", "MEDIUM", "HIGH", "CRITICAL")
RISK_ORDER: dict[str, int] = {level: i for i, level in enumerate(RISK_LEVELS)}


@dataclass(frozen=True)
class ServiceProfile:
    """Maps source-package name patterns to a systemd unit and its process names."""

    unit: str
    processes: frozenset[str]
    source_patterns: tuple[str, ...]

    def matches(self, finding: PackageFinding) -> bool:
        names = (finding.source, finding.package)
        return any(fnmatch(n, pat) for n in names for pat in self.source_patterns)


SERVICE_PROFILES: tuple[ServiceProfile, ...] = (
    ServiceProfile("ssh.service", frozenset({"sshd"}), ("openssh", "openssh-server")),
    ServiceProfile("nginx.service", frozenset({"nginx"}), ("nginx", "nginx-*")),
    ServiceProfile("apache2.service", frozenset({"apache2", "httpd"}), ("apache2", "apache2-*")),
    ServiceProfile(
        "postgresql.service",
        frozenset({"postgres", "postgresql"}),
        ("postgresql", "postgresql-[0-9]*"),
    ),
    ServiceProfile(
        "mysql.service",
        frozenset({"mysqld", "mariadbd"}),
        ("mysql-[0-9]*", "mysql-server*", "mariadb", "mariadb-[0-9]*", "mariadb-server*"),
    ),
    ServiceProfile(
        "docker.service",
        frozenset({"dockerd", "docker-proxy"}),
        ("docker.io", "docker-ce", "moby-engine"),
    ),
    ServiceProfile("redis-server.service", frozenset({"redis-server"}), ("redis", "redis-server")),
)


@dataclass(frozen=True)
class CorrelatedRisk:
    package: str
    version: str
    source: str
    advisory_severity: str
    effective_risk: str
    exposure: str  # "public" | "loopback" | "none"
    sandboxed: bool | None
    unit: str | None
    sockets: tuple[str, ...]
    vulnerability_ids: tuple[str, ...]
    cves: tuple[str, ...]
    context_note: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "package": self.package,
            "version": self.version,
            "source": self.source,
            "advisory_severity": self.advisory_severity,
            "effective_risk": self.effective_risk,
            "exposure": self.exposure,
            "sandboxed": self.sandboxed,
            "unit": self.unit,
            "sockets": list(self.sockets),
            "vulnerability_ids": list(self.vulnerability_ids),
            "cves": list(self.cves),
            "context_note": self.context_note,
        }


@dataclass
class CorrelationResult:
    risks: list[CorrelatedRisk] = field(default_factory=list)

    def counts(self) -> dict[str, int]:
        out = dict.fromkeys(RISK_LEVELS, 0)
        for risk in self.risks:
            out[risk.effective_risk] += 1
        return out

    @property
    def has_critical(self) -> bool:
        return any(r.effective_risk == "CRITICAL" for r in self.risks)

    def to_dict(self) -> dict[str, Any]:
        return {"counts": self.counts(), "risks": [r.to_dict() for r in self.risks]}


def base_risk(severity: str) -> str:
    """Map advisory severity to a risk tier; ``UNKNOWN`` is treated as ``MEDIUM``."""
    return severity if severity in RISK_ORDER else "MEDIUM"


def escalate(level: str, tiers: int = 1) -> str:
    return RISK_LEVELS[min(RISK_ORDER[level] + tiers, len(RISK_LEVELS) - 1)]


def rate(advisory_severity: str, exposure: str, sandboxed: bool | None) -> tuple[str, str]:
    """Return ``(effective_risk, context_note)`` for one exposure context."""
    base = base_risk(advisory_severity)
    sev_label = advisory_severity if advisory_severity in RISK_ORDER else "UNKNOWN (as MEDIUM)"
    sandbox_word = {
        True: "sandboxed (NoNewPrivileges=yes + ProtectSystem=strict|full)",
        False: "NOT sandboxed",
        None: "sandboxing unknown (systemd data unavailable)",
    }[sandboxed]

    if exposure == "public":
        if sandboxed is True:
            effective = escalate(base)
            return effective, (
                f"Listens on a non-loopback interface; unit is {sandbox_word}. "
                f"Escalated one tier from {sev_label}."
            )
        return "CRITICAL", (
            f"Listens on a non-loopback interface and unit is {sandbox_word}. "
            f"Escalated to CRITICAL from {sev_label}."
        )
    if exposure == "loopback":
        if sandboxed is True:
            return "LOW", (
                f"Bound to loopback only inside a {sandbox_word.split(' (')[0]} unit; "
                f"not remotely reachable. Downgraded to LOW from {sev_label}."
            )
        return base, (
            f"Bound to loopback only, but unit is {sandbox_word}; "
            f"local attackers could still reach it. Kept at {sev_label}."
        )
    return base, f"No listening socket attributed to this package. Rated at {sev_label}."


def _profile_for(finding: PackageFinding) -> ServiceProfile | None:
    for profile in SERVICE_PROFILES:
        if profile.matches(finding):
            return profile
    return None


def _attributed_sockets(
    finding: PackageFinding,
    profile: ServiceProfile | None,
    service: ServiceSandbox | None,
    sockets: Sequence[ListeningSocket],
) -> list[ListeningSocket]:
    names = {finding.package, finding.source}
    if profile:
        names |= profile.processes
    main_pid = service.main_pid if service else None
    return [
        s
        for s in sockets
        if (s.process is not None and s.process in names)
        or (main_pid is not None and s.pid == main_pid)
    ]


def correlate(
    findings: Sequence[PackageFinding],
    sockets: Sequence[ListeningSocket],
    services: Sequence[ServiceSandbox] | None,
) -> CorrelationResult:
    """Correlate CVE findings with network exposure and sandboxing.

    ``services=None`` means systemd data was unavailable (sandboxing unknown);
    an empty sequence means systemd was queried and no monitored unit is active.
    """
    by_unit = {s.unit: s for s in services or ()}
    result = CorrelationResult()
    for finding in findings:
        profile = _profile_for(finding)
        service = by_unit.get(profile.unit) if profile else None
        attributed = _attributed_sockets(finding, profile, service, sockets)

        if not attributed:
            exposure = "none"
        elif any(s.is_exposed for s in attributed):
            exposure = "public"
        else:
            exposure = "loopback"

        if service is not None:
            sandboxed: bool | None = service.sandboxed
        elif services is None or profile is None:
            sandboxed = None
        else:
            sandboxed = False  # systemd present but unit not active/managed

        effective, note = rate(finding.max_severity, exposure, sandboxed)
        result.risks.append(
            CorrelatedRisk(
                package=finding.package,
                version=finding.version,
                source=finding.source,
                advisory_severity=finding.max_severity,
                effective_risk=effective,
                exposure=exposure,
                sandboxed=sandboxed,
                unit=service.unit if service else (profile.unit if profile else None),
                sockets=tuple(sorted({s.key for s in attributed})),
                vulnerability_ids=tuple(sorted(v.id for v in finding.vulnerabilities)),
                cves=tuple(finding.cves),
                context_note=note,
            )
        )
    result.risks.sort(
        key=lambda r: (-RISK_ORDER[r.effective_risk], r.exposure != "public", r.package)
    )
    return result
