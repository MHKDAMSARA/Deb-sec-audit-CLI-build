from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from decimal import ROUND_HALF_UP, Decimal
from fnmatch import fnmatchcase
from typing import Any

from deb_sec_audit.cve_scanner import PackageFinding
from deb_sec_audit.hardening import ListeningSocket, ServiceSandbox

RISK_LEVELS: tuple[str, ...] = ("LOW", "MEDIUM", "HIGH", "CRITICAL")
RISK_ORDER: dict[str, int] = {level: i for i, level in enumerate(RISK_LEVELS)}

FORMULA = "R_eff = min(10.0, S_base * W_net * W_sand * W_kern)"
W_NET: dict[str, float] = {"public": 1.30, "none": 1.00, "loopback": 0.50}
W_SAND: dict[str, float] = {
    "strict": 0.70,
    "partial": 1.00,
    "n/a": 1.00,
    "none": 1.25,
    "unknown": 1.25,
}
W_KERN_BEST = 0.85
W_KERN_WORST = 1.15

NET_LABEL = {
    "public": "non-loopback listener",
    "none": "local CLI/IPC, no listener",
    "loopback": "loopback-only listener",
}
SAND_LABEL = {
    "strict": "strict systemd sandbox",
    "partial": "partially sandboxed unit",
    "n/a": "no daemon",
    "none": "unsandboxed active daemon",
    "unknown": "daemon with unknown sandboxing",
}


@dataclass(frozen=True)
class ServiceProfile:
    units: tuple[str, ...]
    processes: frozenset[str]
    source_patterns: tuple[str, ...]
    ports: frozenset[int] = frozenset()

    @property
    def unit(self) -> str:
        return self.units[0]

    def matches(self, finding: PackageFinding) -> bool:
        names = (finding.source.lower(), finding.package.lower())
        return any(fnmatchcase(n, pat.lower()) for n in names for pat in self.source_patterns)


SERVICE_PROFILES: tuple[ServiceProfile, ...] = (
    ServiceProfile(
        ("ssh.service", "sshd.service"), frozenset({"sshd"}), ("openssh", "openssh-server")
    ),
    ServiceProfile(("nginx.service",), frozenset({"nginx"}), ("nginx", "nginx-*")),
    ServiceProfile(
        ("apache2.service", "httpd.service"),
        frozenset({"apache2", "httpd", "httpd-prefork"}),
        ("apache2", "apache2-*", "httpd", "httpd-*"),
    ),
    ServiceProfile(
        ("postgresql.service",),
        frozenset({"postgres", "postgresql"}),
        ("postgresql", "postgresql-[0-9]*", "postgresql[0-9]*", "postgresql-server"),
    ),
    ServiceProfile(
        ("mysql.service", "mysqld.service", "mariadb.service"),
        frozenset({"mysqld", "mariadbd"}),
        (
            "mysql",
            "mysql-[0-9]*",
            "mysql-server*",
            "mariadb",
            "mariadb-[0-9]*",
            "mariadb-server*",
        ),
    ),
    ServiceProfile(
        ("docker.service",),
        frozenset({"dockerd", "docker-proxy"}),
        ("docker.io", "docker-ce", "moby-engine", "docker"),
    ),
    ServiceProfile(
        ("redis-server.service", "redis.service"),
        frozenset({"redis-server"}),
        ("redis", "redis-server"),
    ),
)


def _windows(service: str, ports: set[int], *patterns: str) -> ServiceProfile:
    return ServiceProfile((service,), frozenset(), patterns, frozenset(ports))


WINDOWS_SERVICE_PROFILES: tuple[ServiceProfile, ...] = (
    _windows(
        "LanmanServer",
        {445, 139},
        "windows smb",
        "windows smb server*",
        "windows smbv3 server*",
        "windows server message block*",
    ),
    _windows(
        "TermService",
        {3389},
        "windows remote desktop services*",
        "remote desktop services*",
        "windows remote desktop protocol*",
        "windows remote desktop gateway*",
        "remote desktop gateway*",
    ),
    _windows(
        "HTTP",
        {80, 443},
        "windows http.sys",
        "http.sys",
        "windows http protocol stack*",
        "microsoft internet information services*",
        "windows iis*",
    ),
    _windows("WinRM", {5985, 5986}, "windows remote management*", "winrm*"),
    _windows("DNS", {53}, "windows dns server*", "dns server*"),
    _windows(
        "NTDS",
        {389, 636, 3268, 3269},
        "windows lightweight directory access protocol*",
        "windows ldap*",
        "ldap*",
    ),
    _windows("Kdc", {88}, "windows kerberos*", "windows kdc proxy*", "kerberos*"),
    _windows("RpcSs", {135}, "remote procedure call runtime*", "windows remote procedure call*"),
    _windows("DHCPServer", {67}, "windows dhcp server*", "dhcp server*"),
    _windows("MSMQ", {1801}, "windows message queuing*", "microsoft message queuing*"),
    _windows("NfsService", {2049}, "windows network file system*", "windows nfs*"),
    _windows("IKEEXT", {500, 4500}, "windows internet key exchange*", "windows ike*"),
    _windows("RemoteAccess", {1723}, "windows routing and remote access service*"),
    _windows("SNMP", {161}, "windows snmp*", "microsoft snmp*"),
    _windows("WsusService", {8530, 8531}, "windows server update service*"),
)


def _dec(value: float) -> Decimal:
    return Decimal(repr(value))


def kernel_weight(pass_ratio: float | None) -> float:
    if pass_ratio is None:
        return 1.0
    ratio = min(Decimal(1), max(Decimal(0), _dec(pass_ratio)))
    weight = _dec(W_KERN_WORST) - (_dec(W_KERN_WORST) - _dec(W_KERN_BEST)) * ratio
    return float(weight.quantize(Decimal("0.001"), rounding=ROUND_HALF_UP))


def risk_score(s_base: float, w_net: float, w_sand: float, w_kern: float) -> float:
    product = _dec(s_base) * _dec(w_net) * _dec(w_sand) * _dec(w_kern)
    capped = min(Decimal(10), product)
    return float(capped.quantize(Decimal("0.1"), rounding=ROUND_HALF_UP))


@dataclass(frozen=True)
class CorrelatedRisk:
    package: str
    version: str
    source: str
    advisory_severity: str
    effective_risk: str
    exposure: str
    sandboxed: bool | None
    unit: str | None
    sockets: tuple[str, ...]
    vulnerability_ids: tuple[str, ...]
    cves: tuple[str, ...]
    context_note: str
    base_score: float = 5.5
    effective_score: float = 5.5
    w_net: float = 1.0
    w_sand: float = 1.0
    w_kern: float = 1.0
    sandbox_level: str = "n/a"
    kernel_pass_ratio: float | None = None

    @property
    def multipliers(self) -> dict[str, float]:
        return {"W_net": self.w_net, "W_sand": self.w_sand, "W_kern": self.w_kern}

    @property
    def score_breakdown(self) -> str:
        product = _dec(self.base_score) * _dec(self.w_net) * _dec(self.w_sand) * _dec(self.w_kern)
        raw = format(product, "f")
        if "." in raw:
            raw = raw.rstrip("0").rstrip(".")
        capped = " (capped at 10.0)" if product > 10 else ""
        return (
            f"{self.base_score:.1f} x {self.w_net:.2f} x {self.w_sand:.2f} x {self.w_kern:.3f} "
            f"= {raw}{capped} -> {self.effective_score:.1f}"
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "package": self.package,
            "version": self.version,
            "source": self.source,
            "advisory_severity": self.advisory_severity,
            "effective_risk": self.effective_risk,
            "base_score": self.base_score,
            "effective_score": self.effective_score,
            "multipliers": self.multipliers,
            "score_breakdown": self.score_breakdown,
            "exposure": self.exposure,
            "sandboxed": self.sandboxed,
            "sandbox_level": self.sandbox_level,
            "kernel_pass_ratio": self.kernel_pass_ratio,
            "unit": self.unit,
            "sockets": list(self.sockets),
            "vulnerability_ids": list(self.vulnerability_ids),
            "cves": list(self.cves),
            "context_note": self.context_note,
        }


@dataclass
class CorrelationResult:
    risks: list[CorrelatedRisk] = field(default_factory=list)
    kernel_pass_ratio: float | None = None

    def counts(self) -> dict[str, int]:
        out = dict.fromkeys(RISK_LEVELS, 0)
        for risk in self.risks:
            out[risk.effective_risk] += 1
        return out

    @property
    def has_critical(self) -> bool:
        return any(r.effective_risk == "CRITICAL" for r in self.risks)

    @property
    def max_score(self) -> float | None:
        return max((r.effective_score for r in self.risks), default=None)

    def to_dict(self) -> dict[str, Any]:
        return {
            "formula": FORMULA,
            "weights": {
                "W_net": W_NET,
                "W_sand": W_SAND,
                "W_kern": {
                    "best": W_KERN_BEST,
                    "worst": W_KERN_WORST,
                    "kernel_pass_ratio": self.kernel_pass_ratio,
                    "applied": kernel_weight(self.kernel_pass_ratio),
                },
            },
            "counts": self.counts(),
            "max_effective_score": self.max_score,
            "risks": [r.to_dict() for r in self.risks],
        }


def base_risk(severity: str) -> str:
    return severity if severity in RISK_ORDER else "MEDIUM"


def escalate(level: str, tiers: int = 1) -> str:
    return RISK_LEVELS[min(RISK_ORDER[level] + tiers, len(RISK_LEVELS) - 1)]


def rate(
    advisory_severity: str,
    exposure: str,
    sandboxed: bool | None,
    *,
    unknown_sandbox: str = "systemd data unavailable",
) -> tuple[str, str]:
    base = base_risk(advisory_severity)
    sev_label = advisory_severity if advisory_severity in RISK_ORDER else "UNKNOWN (as MEDIUM)"
    sandbox_word = {
        True: "sandboxed (NoNewPrivileges=yes + ProtectSystem=strict|full)",
        False: "NOT sandboxed",
        None: f"sandboxing unknown ({unknown_sandbox})",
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
    profiles = WINDOWS_SERVICE_PROFILES if finding.resolution == "msrc" else SERVICE_PROFILES
    for profile in profiles:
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
    ports: frozenset[int] = frozenset()
    if profile:
        names |= profile.processes
        ports = profile.ports
    main_pid = service.main_pid if service else None
    return [
        s
        for s in sockets
        if (s.process is not None and s.process in names)
        or (main_pid is not None and s.pid == main_pid)
        or s.port in ports
    ]


UNKNOWN_SANDBOX = {
    "linux": "systemd data unavailable",
    "windows": "not assessed on Windows",
    "darwin": "not assessed on macOS",
}


def _sandbox_level(
    service: ServiceSandbox | None,
    profile: ServiceProfile | None,
    listening: bool,
    systemd_available: bool,
) -> str:
    if service is not None:
        return service.sandbox_level
    if not listening:
        return "n/a"
    if systemd_available and profile is not None:
        return "none"
    return "unknown"


def correlate(
    findings: Sequence[PackageFinding],
    sockets: Sequence[ListeningSocket],
    services: Sequence[ServiceSandbox] | None,
    *,
    kernel_pass_ratio: float | None = None,
    platform: str = "linux",
) -> CorrelationResult:
    unknown_sandbox = UNKNOWN_SANDBOX.get(platform, UNKNOWN_SANDBOX["linux"])
    by_unit = {s.unit: s for s in services or ()}
    w_kern = kernel_weight(kernel_pass_ratio)
    kern_label = (
        "kernel CIS posture unknown"
        if kernel_pass_ratio is None
        else f"kernel CIS {kernel_pass_ratio:.0%} pass"
    )
    result = CorrelationResult(kernel_pass_ratio=kernel_pass_ratio)
    for finding in findings:
        profile = _profile_for(finding)
        service = (
            next((by_unit[u] for u in profile.units if u in by_unit), None) if profile else None
        )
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
            sandboxed = False

        level = _sandbox_level(service, profile, bool(attributed), services is not None)
        s_base = finding.base_score
        w_net, w_sand = W_NET[exposure], W_SAND[level]
        score = risk_score(s_base, w_net, w_sand, w_kern)
        capped = _dec(s_base) * _dec(w_net) * _dec(w_sand) * _dec(w_kern) > 10

        effective, note = rate(
            finding.max_severity, exposure, sandboxed, unknown_sandbox=unknown_sandbox
        )
        exploited = sorted({c for v in finding.vulnerabilities if v.exploited for c in v.cves})
        if exploited:
            shown = ", ".join(exploited[:3]) + (
                f" +{len(exploited) - 3}" if len(exploited) > 3 else ""
            )
            effective = "CRITICAL"
            note = (
                f"Known exploited in the wild ({shown}; CISA KEV / vendor): CRITICAL "
                f"whatever the exposure. {note}"
            )
        note += (
            f" R_eff {score:.1f} = {s_base:.1f} (base) x {w_net:.2f} ({NET_LABEL[exposure]}) "
            f"x {w_sand:.2f} ({SAND_LABEL[level]}) x {w_kern:.3f} ({kern_label})"
            + (", capped at 10.0." if capped else ".")
        )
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
                base_score=s_base,
                effective_score=score,
                w_net=w_net,
                w_sand=w_sand,
                w_kern=w_kern,
                sandbox_level=level,
                kernel_pass_ratio=kernel_pass_ratio,
            )
        )
    result.risks.sort(key=lambda r: (-RISK_ORDER[r.effective_risk], -r.effective_score, r.package))
    return result
