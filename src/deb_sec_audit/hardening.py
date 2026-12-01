"""OS, SSH, firewall, SUID, socket and systemd hardening auditor.

Every check is a pure, rule-based comparison between an observed value and a
CIS-derived expectation. All filesystem roots and the command runner are
injectable so the auditor can be unit-tested against fixtures.
"""

from __future__ import annotations

import glob
import ipaddress
import os
import re
import stat
from collections.abc import Iterable, Sequence
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from deb_sec_audit._utils import CommandRunner, run_command

PASS = "PASS"
FAIL = "FAIL"
SKIP = "SKIP"

# --------------------------------------------------------------------------------------
# Data model
# --------------------------------------------------------------------------------------


@dataclass(frozen=True)
class CheckResult:
    """Result of a single hardening control."""

    control_id: str
    category: str
    title: str
    expected: str
    actual: str | None
    status: str
    remediation: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class ListeningSocket:
    """A listening TCP/UDP socket as reported by ``ss -tulnp``."""

    protocol: str
    address: str
    port: int
    process: str | None = None
    pid: int | None = None

    @property
    def is_wildcard(self) -> bool:
        return self.address in {"0.0.0.0", "::", "*"}

    @property
    def is_loopback(self) -> bool:
        try:
            return ipaddress.ip_address(self.address).is_loopback
        except ValueError:
            return self.address == "localhost"

    @property
    def is_exposed(self) -> bool:
        """True when reachable from a non-loopback interface."""
        return not self.is_loopback

    @property
    def endpoint(self) -> str:
        host = f"[{self.address}]" if ":" in self.address else self.address
        return f"{host}:{self.port}"

    @property
    def key(self) -> str:
        return f"{self.protocol}/{self.endpoint}"

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["exposed"] = self.is_exposed
        return data


@dataclass(frozen=True)
class ServiceSandbox:
    """systemd sandboxing properties of a network-facing unit."""

    unit: str
    load_state: str
    active_state: str
    main_pid: int | None
    no_new_privileges: str | None
    protect_system: str | None
    protect_home: str | None
    private_tmp: str | None

    @property
    def active(self) -> bool:
        return self.active_state == "active"

    @property
    def sandboxed(self) -> bool:
        """``NoNewPrivileges=yes`` plus ``ProtectSystem=strict|full``."""
        return self.no_new_privileges == "yes" and self.protect_system in {"strict", "full"}

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["sandboxed"] = self.sandboxed
        return data


@dataclass
class HardeningReport:
    """Aggregated hardening results."""

    checks: list[CheckResult] = field(default_factory=list)
    sockets: list[ListeningSocket] = field(default_factory=list)
    services: list[ServiceSandbox] = field(default_factory=list)
    unexpected_suid: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    systemd_available: bool = False
    sockets_available: bool = False

    @property
    def passed(self) -> int:
        return sum(1 for c in self.checks if c.status == PASS)

    @property
    def failed(self) -> int:
        return sum(1 for c in self.checks if c.status == FAIL)

    @property
    def skipped(self) -> int:
        return sum(1 for c in self.checks if c.status == SKIP)

    @property
    def score(self) -> float | None:
        return compute_score(self.checks)

    def to_dict(self) -> dict[str, Any]:
        return {
            "score": self.score,
            "passed": self.passed,
            "failed": self.failed,
            "skipped": self.skipped,
            "checks": [c.to_dict() for c in self.checks],
            "sockets": [s.to_dict() for s in self.sockets],
            "services": [s.to_dict() for s in self.services],
            "unexpected_suid": list(self.unexpected_suid),
            "notes": list(self.notes),
            "systemd_available": self.systemd_available,
            "sockets_available": self.sockets_available,
        }


def compute_score(checks: Iterable[CheckResult]) -> float | None:
    """Percentage of evaluated (non-skipped) controls that pass, rounded to 0.1."""
    evaluated = [c for c in checks if c.status in (PASS, FAIL)]
    if not evaluated:
        return None
    passed = sum(1 for c in evaluated if c.status == PASS)
    return round(100.0 * passed / len(evaluated), 1)


# --------------------------------------------------------------------------------------
# Kernel / sysctl
# --------------------------------------------------------------------------------------


@dataclass(frozen=True)
class SysctlControl:
    key: str
    expected: str
    accepted: frozenset[str]
    title: str


SYSCTL_CONTROLS: tuple[SysctlControl, ...] = (
    SysctlControl("kernel.randomize_va_space", "2", frozenset({"2"}), "Full ASLR enabled"),
    SysctlControl(
        "kernel.yama.ptrace_scope",
        "1",
        frozenset({"1", "2", "3"}),
        "ptrace restricted to descendants (Yama)",
    ),
    SysctlControl("net.ipv4.ip_forward", "0", frozenset({"0"}), "IPv4 forwarding disabled"),
    SysctlControl(
        "net.ipv4.conf.all.accept_redirects",
        "0",
        frozenset({"0"}),
        "ICMP redirects not accepted",
    ),
    SysctlControl("net.ipv4.tcp_syncookies", "1", frozenset({"1"}), "TCP SYN cookies enabled"),
    SysctlControl(
        "net.ipv4.conf.all.rp_filter", "1", frozenset({"1"}), "Strict reverse-path filtering"
    ),
    SysctlControl("fs.suid_dumpable", "0", frozenset({"0"}), "SUID core dumps disabled"),
)


def read_sysctl(key: str, proc_root: Path) -> str | None:
    """Read ``key`` from ``<proc_root>/sys``; returns ``None`` if unreadable."""
    path = proc_root / "sys" / Path(*key.split("."))
    try:
        return " ".join(path.read_text(encoding="utf-8").split())
    except OSError:
        return None


def check_sysctl(proc_root: Path = Path("/proc")) -> list[CheckResult]:
    results: list[CheckResult] = []
    for ctl in SYSCTL_CONTROLS:
        actual = read_sysctl(ctl.key, proc_root)
        status = SKIP if actual is None else PASS if actual in ctl.accepted else FAIL
        results.append(
            CheckResult(
                control_id=f"sysctl.{ctl.key}",
                category="kernel",
                title=ctl.title,
                expected=ctl.expected,
                actual=actual,
                status=status,
                remediation=f"sysctl -w {ctl.key}={ctl.expected} "
                f"(persist in /etc/sysctl.d/99-deb-sec-audit.conf)",
            )
        )
    return results


# --------------------------------------------------------------------------------------
# SSH daemon
# --------------------------------------------------------------------------------------

#: OpenSSH compiled-in defaults used when a keyword is absent.
SSHD_DEFAULTS: dict[str, str] = {
    "permitrootlogin": "prohibit-password",
    "passwordauthentication": "yes",
    "x11forwarding": "no",
    "permitemptypasswords": "no",
    "maxauthtries": "6",
    "clientaliveinterval": "0",
}

#: Canonical spelling used in reports and remediation.
SSHD_CANONICAL: dict[str, str] = {
    "permitrootlogin": "PermitRootLogin",
    "passwordauthentication": "PasswordAuthentication",
    "x11forwarding": "X11Forwarding",
    "permitemptypasswords": "PermitEmptyPasswords",
    "maxauthtries": "MaxAuthTries",
    "clientaliveinterval": "ClientAliveInterval",
}


def parse_sshd_config(path: Path) -> dict[str, str]:
    """Parse effective *global* sshd settings with OpenSSH semantics.

    * Keywords are case-insensitive; the **first** occurrence wins.
    * ``Include`` directives are expanded in place (globs sorted lexically,
      relative paths resolved against the main config's directory).
    * Parsing of global settings stops at the first ``Match`` block.

    Returns a dict keyed by lowercase keyword. A missing file yields ``{}``.
    """
    settings: dict[str, str] = {}
    _parse_sshd_file(path, path.parent, settings, set())
    return settings


def _parse_sshd_file(path: Path, base_dir: Path, settings: dict[str, str], seen: set[Path]) -> bool:
    """Parse one file; returns ``False`` when a ``Match`` block ended global parsing."""
    try:
        resolved = path.resolve()
    except OSError:
        resolved = path
    if resolved in seen:
        return True
    seen.add(resolved)
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return True

    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = re.split(r"\s*=\s*|\s+", line, maxsplit=1)
        keyword = parts[0].lower()
        value = parts[1].strip() if len(parts) > 1 else ""
        if keyword == "match":
            return False
        if keyword == "include":
            for pattern in value.split():
                pattern_path = Path(pattern)
                if not pattern_path.is_absolute():
                    pattern_path = base_dir / pattern_path
                for match in sorted(glob.glob(str(pattern_path))):
                    if not _parse_sshd_file(Path(match), base_dir, settings, seen):
                        return False
            continue
        if value.startswith('"') and value.endswith('"') and len(value) >= 2:
            value = value[1:-1]
        settings.setdefault(keyword, value)
    return True


def check_sshd(config_path: Path = Path("/etc/ssh/sshd_config")) -> list[CheckResult]:
    """Evaluate SSH daemon controls. Skips all controls if the config is absent."""
    if not config_path.is_file():
        return [
            CheckResult(
                control_id=f"ssh.{SSHD_CANONICAL[k]}",
                category="ssh",
                title=f"sshd {SSHD_CANONICAL[k]}",
                expected=_ssh_expected(k),
                actual=None,
                status=SKIP,
                remediation="sshd_config not found (OpenSSH server not installed?)",
            )
            for k in SSHD_DEFAULTS
        ]

    cfg = parse_sshd_config(config_path)
    results: list[CheckResult] = []
    for key in SSHD_DEFAULTS:
        explicit = key in cfg
        value = cfg.get(key, SSHD_DEFAULTS[key])
        ok = _ssh_value_ok(key, value)
        actual = value if explicit else f"{value} (default)"
        canonical = SSHD_CANONICAL[key]
        results.append(
            CheckResult(
                control_id=f"ssh.{canonical}",
                category="ssh",
                title=f"sshd {canonical}",
                expected=_ssh_expected(key),
                actual=actual,
                status=PASS if ok else FAIL,
                remediation=f"Set '{canonical} {_ssh_fix_value(key)}' in sshd_config",
            )
        )
    return results


def _ssh_expected(key: str) -> str:
    return {
        "permitrootlogin": "no",
        "passwordauthentication": "no",
        "x11forwarding": "no",
        "permitemptypasswords": "no",
        "maxauthtries": "<= 4",
        "clientaliveinterval": "> 0",
    }[key]


def _ssh_fix_value(key: str) -> str:
    return {
        "maxauthtries": "4",
        "clientaliveinterval": "300",
    }.get(key, "no")


def _ssh_value_ok(key: str, value: str) -> bool:
    value = value.strip().lower()
    if key in ("maxauthtries", "clientaliveinterval"):
        match = re.match(r"^(\d+)", value)
        if not match:
            return False
        number = int(match.group(1))
        return number <= 4 if key == "maxauthtries" else number > 0
    return value == "no"


# --------------------------------------------------------------------------------------
# Firewall
# --------------------------------------------------------------------------------------


def check_firewall(runner: CommandRunner = run_command) -> CheckResult:
    """Firewall is considered active if ``ufw`` is active or nftables has a hooked chain."""
    evidence: list[str] = []

    ufw = runner(["ufw", "status"])
    if ufw is not None and ufw.ok:
        first = ufw.stdout.strip().splitlines()[0] if ufw.stdout.strip() else ""
        if re.search(r"^Status:\s*active\b", ufw.stdout, re.MULTILINE):
            return _fw_result(PASS, "ufw: active")
        evidence.append(f"ufw: {first.split(':', 1)[-1].strip() or 'unknown'}")
    elif ufw is not None:
        evidence.append("ufw: unreadable (needs root?)")

    nft = runner(["nft", "list", "ruleset"])
    if nft is not None and nft.ok:
        if re.search(r"\bhook\s+(input|prerouting)\b", nft.stdout):
            return _fw_result(PASS, "nftables: input hook present")
        evidence.append("nftables: no input chains")
    elif nft is not None:
        evidence.append("nftables: unreadable (needs root?)")

    if ufw is None and nft is None:
        return _fw_result(SKIP, None)
    if all("unreadable" in e for e in evidence):
        return _fw_result(SKIP, "; ".join(evidence))
    return _fw_result(FAIL, "; ".join(evidence) or "inactive")


def _fw_result(status: str, actual: str | None) -> CheckResult:
    return CheckResult(
        control_id="firewall.active",
        category="firewall",
        title="Host firewall active (ufw or nftables)",
        expected="active",
        actual=actual,
        status=status,
        remediation="ufw default deny incoming && ufw allow OpenSSH && ufw enable",
    )


# --------------------------------------------------------------------------------------
# SUID / SGID surface
# --------------------------------------------------------------------------------------

SUID_SCAN_DIRS: tuple[str, ...] = ("/usr/bin", "/usr/sbin", "/bin", "/sbin")

#: Binaries that legitimately carry SUID/SGID bits on stock Debian/Ubuntu.
SUID_ALLOWLIST: frozenset[str] = frozenset(
    {
        "at",
        "bsd-write",
        "chage",
        "chfn",
        "chsh",
        "crontab",
        "dotlockfile",
        "expiry",
        "fusermount",
        "fusermount3",
        "gpasswd",
        "ksu",
        "locate",
        "mail-lock",
        "mail-touchlock",
        "mail-unlock",
        "mlocate",
        "mount",
        "mount.cifs",
        "mount.nfs",
        "netstat",
        "newgidmap",
        "newgrp",
        "newuidmap",
        "ntfs-3g",
        "pam_extrausers_chkpwd",
        "passwd",
        "ping",
        "ping6",
        "pkexec",
        "plocate",
        "pppd",
        "sg",
        "ssh-agent",
        "staprun",
        "su",
        "sudo",
        "sudoedit",
        "sudo.ws",
        "sudo-rs",
        "su-rs",
        "traceroute6.iputils",
        "umount",
        "unix_chkpwd",
        "vmware-user-suid-wrapper",
        "wall",
        "write",
        "write.ul",
        "Xorg.wrap",
        "exim4",
        "procmail",
    }
)


def find_suid_binaries(dirs: Sequence[str | Path] = SUID_SCAN_DIRS) -> list[str]:
    """Return sorted, de-duplicated real paths of SUID/SGID regular files in ``dirs``."""
    found: set[str] = set()
    for directory in dirs:
        try:
            entries = list(os.scandir(directory))
        except OSError:
            continue
        for entry in entries:
            try:
                st = entry.stat(follow_symlinks=False)
            except OSError:
                continue
            if not stat.S_ISREG(st.st_mode):
                continue
            if st.st_mode & (stat.S_ISUID | stat.S_ISGID):
                found.add(os.path.realpath(entry.path))
    return sorted(found)


def check_suid(
    dirs: Sequence[str | Path] = SUID_SCAN_DIRS,
    allowlist: frozenset[str] = SUID_ALLOWLIST,
) -> tuple[CheckResult, list[str]]:
    existing = [d for d in dirs if Path(d).is_dir()]
    if os.name != "posix" or not existing:
        return (
            CheckResult(
                control_id="suid.unexpected",
                category="privilege",
                title="No unexpected SUID/SGID binaries",
                expected="0 unexpected",
                actual=None,
                status=SKIP,
            ),
            [],
        )
    unexpected = [p for p in find_suid_binaries(existing) if Path(p).name not in allowlist]
    return (
        CheckResult(
            control_id="suid.unexpected",
            category="privilege",
            title="No unexpected SUID/SGID binaries",
            expected="0 unexpected",
            actual=f"{len(unexpected)} unexpected",
            status=PASS if not unexpected else FAIL,
            remediation="Review each binary; remove the bit with 'chmod u-s,g-s <path>' "
            "or 'dpkg-statoverride' if not required",
        ),
        unexpected,
    )


# --------------------------------------------------------------------------------------
# Listening sockets
# --------------------------------------------------------------------------------------

_PROC_RE = re.compile(r'\("([^"]+)",pid=(\d+)')


def parse_ss_output(text: str) -> list[ListeningSocket]:
    """Parse ``ss -tulnp`` output into sorted, de-duplicated sockets."""
    sockets: set[ListeningSocket] = set()
    for line in text.splitlines():
        cols = line.split()
        if len(cols) < 5 or cols[0].lower() == "netid":
            continue
        protocol = cols[0].lower()
        if protocol not in {"tcp", "udp"}:
            continue
        parsed = _split_endpoint(cols[4])
        if parsed is None:
            continue
        address, port = parsed
        process: str | None = None
        pid: int | None = None
        rest = " ".join(cols[6:])
        match = _PROC_RE.search(rest)
        if match:
            process, pid = match.group(1), int(match.group(2))
        sockets.add(ListeningSocket(protocol, address, port, process, pid))
    return sorted(sockets, key=lambda s: (s.protocol, s.port, s.address, s.process or ""))


def _split_endpoint(token: str) -> tuple[str, int] | None:
    host, sep, port_s = token.rpartition(":")
    if not sep or not port_s.isdigit():
        return None
    host = host.strip("[]")
    host = host.split("%", 1)[0]  # strip interface scope (127.0.0.53%lo, fe80::1%eth0)
    if host in {"*", ""}:
        host = "0.0.0.0"
    return host, int(port_s)


def collect_sockets(runner: CommandRunner = run_command) -> list[ListeningSocket] | None:
    result = runner(["ss", "-tulnp"])
    if result is None or not result.ok:
        return None
    return parse_ss_output(result.stdout)


# --------------------------------------------------------------------------------------
# systemd sandboxing
# --------------------------------------------------------------------------------------

NETWORK_SERVICES: tuple[str, ...] = (
    "ssh.service",
    "nginx.service",
    "apache2.service",
    "postgresql.service",
    "mysql.service",
    "docker.service",
    "redis-server.service",
)

_SYSTEMD_PROPS = (
    "LoadState",
    "ActiveState",
    "MainPID",
    "NoNewPrivileges",
    "ProtectSystem",
    "ProtectHome",
    "PrivateTmp",
)


def parse_systemctl_show(unit: str, text: str) -> ServiceSandbox:
    props: dict[str, str] = {}
    for line in text.splitlines():
        key, sep, value = line.partition("=")
        if sep:
            props[key.strip()] = value.strip()
    pid_s = props.get("MainPID", "")
    main_pid = int(pid_s) if pid_s.isdigit() and int(pid_s) > 0 else None
    return ServiceSandbox(
        unit=unit,
        load_state=props.get("LoadState", "unknown"),
        active_state=props.get("ActiveState", "unknown"),
        main_pid=main_pid,
        no_new_privileges=props.get("NoNewPrivileges"),
        protect_system=props.get("ProtectSystem"),
        protect_home=props.get("ProtectHome"),
        private_tmp=props.get("PrivateTmp"),
    )


def collect_services(
    runner: CommandRunner = run_command, units: Sequence[str] = NETWORK_SERVICES
) -> list[ServiceSandbox] | None:
    """Return active units' sandbox settings; ``None`` if systemd is unavailable."""
    services: list[ServiceSandbox] = []
    probe_ok = False
    for unit in units:
        result = runner(["systemctl", "show", unit, "--property=" + ",".join(_SYSTEMD_PROPS)])
        if result is None:
            return None
        if not result.ok:
            continue
        probe_ok = True
        svc = parse_systemctl_show(unit, result.stdout)
        if svc.load_state == "loaded" and svc.active:
            services.append(svc)
    if not probe_ok:
        return None
    return sorted(services, key=lambda s: s.unit)


def check_services(services: Sequence[ServiceSandbox]) -> list[CheckResult]:
    results: list[CheckResult] = []
    for svc in services:
        specs = (
            ("NoNewPrivileges", svc.no_new_privileges, {"yes"}, "yes"),
            ("ProtectSystem", svc.protect_system, {"strict", "full"}, "strict|full"),
            ("ProtectHome", svc.protect_home, {"yes", "read-only", "tmpfs"}, "yes|read-only"),
            ("PrivateTmp", svc.private_tmp, {"yes"}, "yes"),
        )
        for prop, actual, accepted, expected in specs:
            results.append(
                CheckResult(
                    control_id=f"systemd.{svc.unit}.{prop}",
                    category="systemd",
                    title=f"{svc.unit} {prop}",
                    expected=expected,
                    actual=actual,
                    status=PASS if actual in accepted else FAIL,
                    remediation=f"systemctl edit {svc.unit} -> [Service] "
                    f"{prop}={expected.split('|')[0]}",
                )
            )
    return results


# --------------------------------------------------------------------------------------
# Orchestration
# --------------------------------------------------------------------------------------


def run_hardening_audit(
    *,
    proc_root: Path = Path("/proc"),
    sshd_config: Path = Path("/etc/ssh/sshd_config"),
    suid_dirs: Sequence[str | Path] = SUID_SCAN_DIRS,
    runner: CommandRunner = run_command,
) -> HardeningReport:
    """Run every hardening check; never raises on missing files or binaries."""
    report = HardeningReport()
    report.checks.extend(check_sysctl(proc_root))
    report.checks.extend(check_sshd(sshd_config))
    report.checks.append(check_firewall(runner))

    suid_check, unexpected = check_suid(suid_dirs)
    report.checks.append(suid_check)
    report.unexpected_suid = unexpected

    sockets = collect_sockets(runner)
    if sockets is None:
        report.notes.append("ss unavailable: listening sockets not collected")
    else:
        report.sockets = sockets
        report.sockets_available = True

    services = collect_services(runner)
    if services is None:
        report.notes.append("systemctl unavailable: service sandboxing not evaluated")
    else:
        report.services = services
        report.systemd_available = True
        report.checks.extend(check_services(services))

    if all(c.status == SKIP for c in report.checks if c.category == "kernel"):
        report.notes.append(f"{proc_root / 'sys'} unreadable: kernel controls skipped")
    return report
