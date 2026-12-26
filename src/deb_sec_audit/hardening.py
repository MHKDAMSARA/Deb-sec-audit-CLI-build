"""OS, SSH, firewall, SUID, AppArmor, patching, mount, socket and systemd auditor.

Every check is a pure, rule-based comparison between an observed value and a
CIS-derived expectation. All filesystem roots and the command runner are
injectable so the auditor can be unit-tested against fixtures, and every probe
degrades to ``SKIP`` when a file or binary is unavailable.
"""

from __future__ import annotations

import glob
import ipaddress
import json
import os
import re
import stat
from collections.abc import Iterable, Sequence
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

from deb_sec_audit._utils import CommandRunner, run_command
from deb_sec_audit.platforms import EXPECTED_MAC, FAMILY_DEBIAN, UPDATE_MECHANISM

if TYPE_CHECKING:
    from deb_sec_audit.endpoint import Identity

PASS = "PASS"
FAIL = "FAIL"
SKIP = "SKIP"
#: A failing control whose risk a policy file accepts until a date (see :mod:`policy`).
WAIVED = "WAIVED"

DEFAULT_PROC = Path("/proc")
DEFAULT_SYS = Path("/sys")
DEFAULT_ETC = Path("/etc")
DEFAULT_SSHD_CONFIG = Path("/etc/ssh/sshd_config")
DEFAULT_APT_DIR = Path("/etc/apt")
DEFAULT_UNATTENDED_BIN = Path("/usr/bin/unattended-upgrade")

# --------------------------------------------------------------------------------------
# Data model
# --------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Limits:
    """Numeric thresholds a policy file may change; the defaults are CIS-style values."""

    #: ``win.password.min-length``: minimum password length.
    password_min_length: int = 14
    #: ``win.lockout.threshold``: most invalid attempts before lockout (1..N passes).
    lockout_threshold_max: int = 5
    #: ``win.updates.recent``: newest installed update at most this many days old.
    patch_max_age_days: int = 45
    #: ``win.antivirus.signatures``: Defender signatures at most this many days old.
    signature_max_age_days: int = 7
    #: ``mac.screenlock`` and ``desktop.screenlock``: a password is required within this
    #: many seconds of the screen saver starting.
    screen_lock_max_delay: int = 5
    #: ``desktop.screenlock`` (Linux): the desktop locks after at most this many seconds
    #: without input (CIS: 900).
    screen_idle_max_seconds: int = 900
    #: ``ssh.MaxAuthTries``: at most this many authentication attempts.
    ssh_max_auth_tries: int = 4

    def to_dict(self) -> dict[str, int]:
        return asdict(self)


DEFAULT_LIMITS = Limits()


@dataclass(frozen=True)
class CheckResult:
    """Result of a single hardening control.

    ``evidence`` explains where the observed value came from (``file:line``, a
    command, or a compiled-in default). ``location``/``line`` carry the same
    information as a machine-readable path for SARIF export (``line`` 0 = unknown).
    """

    control_id: str
    category: str
    title: str
    expected: str
    actual: str | None
    status: str
    remediation: str = ""
    severity: str = "MEDIUM"
    evidence: str = ""
    location: str = ""
    line: int = 0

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
    fragment_path: str = ""

    @property
    def active(self) -> bool:
        return self.active_state == "active"

    @property
    def sandboxed(self) -> bool:
        """Strict sandbox: ``NoNewPrivileges=yes`` plus ``ProtectSystem=strict|full``."""
        return self.no_new_privileges == "yes" and self.protect_system in {"strict", "full"}

    @property
    def sandbox_level(self) -> str:
        """``strict``, ``partial`` (some hardening, not strict) or ``none``."""
        if self.sandboxed:
            return "strict"
        hardened = (
            self.no_new_privileges == "yes"
            or self.protect_system in {"yes", "full", "strict"}
            or self.protect_home in {"yes", "read-only", "tmpfs"}
            or self.private_tmp == "yes"
        )
        return "partial" if hardened else "none"

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["sandboxed"] = self.sandboxed
        data["sandbox_level"] = self.sandbox_level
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
    os_name: str = ""
    os_version: str = ""
    #: Linux: laptop, desktop, server, virtual machine, container, WSL or unknown.
    form_factor: str = ""
    #: Raw OS facts for the Windows/macOS CVE scan (build, edition, installed KBs...);
    #: internal, not part of the JSON report.
    os_facts: dict[str, Any] = field(default_factory=dict)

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
    def waived(self) -> int:
        return sum(1 for c in self.checks if c.status == WAIVED)

    @property
    def score(self) -> float | None:
        return compute_score(self.checks)

    def category_pass_ratio(self, category: str) -> float | None:
        """Fraction of evaluated controls in ``category`` that pass; ``None`` if none ran."""
        evaluated = [c for c in self.checks if c.category == category and c.status in (PASS, FAIL)]
        if not evaluated:
            return None
        return sum(1 for c in evaluated if c.status == PASS) / len(evaluated)

    def to_dict(self) -> dict[str, Any]:
        return {
            "score": self.score,
            "passed": self.passed,
            "failed": self.failed,
            "skipped": self.skipped,
            "waived": self.waived,
            "kernel_pass_ratio": self.category_pass_ratio("kernel"),
            "checks": [c.to_dict() for c in self.checks],
            "sockets": [s.to_dict() for s in self.sockets],
            "services": [s.to_dict() for s in self.services],
            "unexpected_suid": list(self.unexpected_suid),
            "notes": list(self.notes),
            "systemd_available": self.systemd_available,
            "sockets_available": self.sockets_available,
            "os_name": self.os_name,
            "os_version": self.os_version,
            "form_factor": self.form_factor,
        }


def compute_score(checks: Iterable[CheckResult]) -> float | None:
    """Percentage of evaluated controls that pass, rounded to 0.1.

    Skipped controls and waived ones (accepted risks) are left out.
    """
    evaluated = [c for c in checks if c.status in (PASS, FAIL)]
    if not evaluated:
        return None
    passed = sum(1 for c in evaluated if c.status == PASS)
    return round(100.0 * passed / len(evaluated), 1)


@dataclass(frozen=True)
class ControlSpec:
    """Static metadata of a control; :meth:`result` pairs it with an observation.

    Used by the Windows and macOS auditors, whose controls are evaluated from
    collected facts rather than from Linux files.
    """

    control_id: str
    category: str
    title: str
    expected: str
    severity: str = "MEDIUM"
    location: str = ""
    remediation: str = ""

    def result(
        self,
        status: str,
        actual: str | None,
        evidence: str = "",
        *,
        severity: str | None = None,
        location: str | None = None,
    ) -> CheckResult:
        return CheckResult(
            control_id=self.control_id,
            category=self.category,
            title=self.title,
            expected=self.expected,
            actual=actual,
            status=status,
            remediation=self.remediation,
            severity=severity or self.severity,
            evidence=evidence,
            location=self.location if location is None else location,
        )

    def skip(self, reason: str) -> CheckResult:
        return self.result(SKIP, None, reason)


def _posix(path: Path) -> str:
    return path.as_posix()


def _read_text(path: Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


# --------------------------------------------------------------------------------------
# Kernel / sysctl
# --------------------------------------------------------------------------------------


@dataclass(frozen=True)
class SysctlControl:
    key: str
    expected: str
    accepted: frozenset[str]
    title: str
    severity: str = "MEDIUM"


SYSCTL_CONTROLS: tuple[SysctlControl, ...] = (
    SysctlControl("kernel.randomize_va_space", "2", frozenset({"2"}), "Full ASLR enabled", "HIGH"),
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
        "net.ipv4.conf.all.rp_filter",
        "1",
        frozenset({"1"}),
        "Strict reverse-path filtering",
        "LOW",
    ),
    SysctlControl("fs.suid_dumpable", "0", frozenset({"0"}), "SUID core dumps disabled"),
)

IP_FORWARD = "net.ipv4.ip_forward"
ACCEPT_REDIRECTS = "net.ipv4.conf.all.accept_redirects"
#: Interfaces take their accept_redirects from here: a new one, and an existing one whose
#: own value was never set, which follows it when it changes.
REDIRECTS_DEFAULT = "net.ipv4.conf.default.accept_redirects"
_SYSCTL_DROPIN = "/etc/sysctl.d/99-deb-sec-audit.conf"


def _sysctl_hint(ctl: SysctlControl) -> str:
    """The manual fix for ``ctl``; turning forwarding off turns ICMP redirects back on."""
    if ctl.key == IP_FORWARD:
        return (
            f"sysctl -w {IP_FORWARD}=0, then sysctl -w {ACCEPT_REDIRECTS}=0 and sysctl -w "
            f"{REDIRECTS_DEFAULT}=0, because turning forwarding off makes the kernel accept "
            f"ICMP redirects again (persist all three, in this order, in {_SYSCTL_DROPIN})"
        )
    if ctl.key == ACCEPT_REDIRECTS:
        return (
            f"sysctl -w {ACCEPT_REDIRECTS}=0 and sysctl -w {REDIRECTS_DEFAULT}=0 "
            f"(persist both in {_SYSCTL_DROPIN})"
        )
    return f"sysctl -w {ctl.key}={ctl.expected} (persist in {_SYSCTL_DROPIN})"


def _redirects_by_default(proc_root: Path) -> str | None:
    """``default.accept_redirects`` if it lets interfaces accept ICMP redirects, else None.

    With forwarding off, an interface accepts redirects when "all" OR its own value is 1,
    and its own value comes from "default". With forwarding on, both must be 1, so
    ``all.accept_redirects = 0`` is enough.
    """
    default = read_sysctl(REDIRECTS_DEFAULT, proc_root)
    if default in (None, "0") or read_sysctl(IP_FORWARD, proc_root) == "1":
        return None
    return default


def sysctl_path(key: str, proc_root: Path) -> Path:
    return proc_root / "sys" / Path(*key.split("."))


def read_sysctl(key: str, proc_root: Path) -> str | None:
    """Read ``key`` from ``<proc_root>/sys``; returns ``None`` if unreadable."""
    text = _read_text(sysctl_path(key, proc_root))
    return None if text is None else " ".join(text.split())


def check_sysctl(proc_root: Path = DEFAULT_PROC) -> list[CheckResult]:
    results: list[CheckResult] = []
    for ctl in SYSCTL_CONTROLS:
        path = sysctl_path(ctl.key, proc_root)
        actual = read_sysctl(ctl.key, proc_root)
        status = SKIP if actual is None else PASS if actual in ctl.accepted else FAIL
        evidence = _posix(path) if actual is not None else f"{_posix(path)} unreadable"
        default = _redirects_by_default(proc_root) if ctl.key == ACCEPT_REDIRECTS else None
        if status == PASS and default is not None:
            status, actual = FAIL, f"{actual} (default: {default})"
            evidence += f"; {_posix(sysctl_path(REDIRECTS_DEFAULT, proc_root))}"
        results.append(
            CheckResult(
                control_id=f"sysctl.{ctl.key}",
                category="kernel",
                title=ctl.title,
                expected=ctl.expected,
                actual=actual,
                status=status,
                remediation=_sysctl_hint(ctl),
                severity=ctl.severity,
                evidence=evidence,
                location=_posix(path),
                line=1 if actual is not None else 0,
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

SSHD_SEVERITY: dict[str, str] = {
    "permitrootlogin": "HIGH",
    "passwordauthentication": "HIGH",
    "x11forwarding": "LOW",
    "permitemptypasswords": "CRITICAL",
    "maxauthtries": "MEDIUM",
    "clientaliveinterval": "LOW",
}

#: ``sshd -T`` prints legacy spellings for some values.
_SSHD_VALUE_ALIASES: dict[str, str] = {"without-password": "prohibit-password"}
_MAX_INCLUDE_DEPTH = 16


@dataclass(frozen=True)
class SshdDirective:
    """The winning (first) occurrence of a global sshd keyword."""

    keyword: str
    value: str
    path: str
    line: int

    @property
    def where(self) -> str:
        return f"{self.path}:{self.line}"


def parse_sshd_directives(path: Path) -> dict[str, SshdDirective]:
    """Parse effective *global* sshd settings with OpenSSH semantics, keeping provenance.

    * Keywords are case-insensitive and the **first** occurrence wins.
    * ``Include`` is expanded in place (globs sorted lexically); relative patterns
      resolve against the main config's directory (``/etc/ssh`` on a real host).
    * ``Match`` makes the rest of *that file* conditional. As in OpenSSH, global
      context is restored after an ``Include``d file ends.
    * A word starting with ``#`` ends the line.

    Returns ``{lowercase keyword: SshdDirective}``. A missing file yields ``{}``.
    """
    found: dict[str, SshdDirective] = {}
    _parse_sshd_file(path, path.parent, found, set(), 0)
    return found


def parse_sshd_config(path: Path) -> dict[str, str]:
    """Like :func:`parse_sshd_directives` but returns only ``{keyword: value}``."""
    return {k: d.value for k, d in parse_sshd_directives(path).items()}


def _split_sshd_line(line: str) -> tuple[str, str]:
    parts = re.split(r"\s*=\s*|\s+", line, maxsplit=1)
    keyword = parts[0].lower()
    value = parts[1].strip() if len(parts) > 1 else ""
    tokens = value.split()
    for i, token in enumerate(tokens):
        if token.startswith("#"):
            value = " ".join(tokens[:i])
            break
    if len(value) >= 2 and value[0] == value[-1] == '"':
        value = value[1:-1]
    return keyword, value


def _parse_sshd_file(
    path: Path,
    base_dir: Path,
    found: dict[str, SshdDirective],
    seen: set[Path],
    depth: int,
) -> None:
    if depth > _MAX_INCLUDE_DEPTH:
        return
    try:
        resolved = path.resolve()
    except OSError:
        resolved = path
    if resolved in seen:
        return
    seen.add(resolved)
    text = _read_text(path)
    if text is None:
        return

    for lineno, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        keyword, value = _split_sshd_line(line)
        if keyword == "match":
            return  # remainder of this file is conditional
        if keyword == "include":
            for pattern in value.split():
                pattern_path = Path(pattern)
                if not pattern_path.is_absolute():
                    pattern_path = base_dir / pattern_path
                for match in sorted(glob.glob(str(pattern_path))):
                    _parse_sshd_file(Path(match), base_dir, found, seen, depth + 1)
            continue
        if keyword not in found:
            found[keyword] = SshdDirective(keyword, value, _posix(path), lineno)


def sshd_effective_config(runner: CommandRunner, config_path: Path) -> dict[str, str] | None:
    """Return ``sshd -T`` output as ``{keyword: value}``.

    ``None`` when ``sshd`` is missing or not permitted (it needs root to read the
    host keys), in which case callers fall back to static parsing.
    """
    for executable in ("sshd", "/usr/sbin/sshd"):
        result = runner([executable, "-T", "-f", str(config_path)])
        if result is None:
            continue
        if not result.ok:
            return None
        values: dict[str, str] = {}
        for line in result.stdout.splitlines():
            keyword, _, value = line.strip().partition(" ")
            if keyword:
                values.setdefault(keyword.lower(), value.strip())
        return values or None
    return None


def _sshd_norm(value: str) -> str:
    lowered = value.strip().lower()
    return _SSHD_VALUE_ALIASES.get(lowered, lowered)


def check_sshd(
    config_path: Path = DEFAULT_SSHD_CONFIG,
    *,
    runner: CommandRunner | None = None,
    limits: Limits = DEFAULT_LIMITS,
) -> list[CheckResult]:
    """Evaluate SSH daemon controls; skipped entirely if the config is absent.

    When ``runner`` is given, ``sshd -T`` (effective configuration) is preferred
    and the static first-match-wins parse supplies file:line provenance.
    """
    if not config_path.is_file():
        return [
            CheckResult(
                control_id=f"ssh.{SSHD_CANONICAL[k]}",
                category="ssh",
                title=f"sshd {SSHD_CANONICAL[k]}",
                expected=_ssh_expected(k, limits),
                actual=None,
                status=SKIP,
                remediation="sshd_config not found (OpenSSH server not installed?)",
                severity=SSHD_SEVERITY[k],
                evidence=f"{_posix(config_path)} not found",
            )
            for k in SSHD_DEFAULTS
        ]

    directives = parse_sshd_directives(config_path)
    effective = sshd_effective_config(runner, config_path) if runner is not None else None
    results: list[CheckResult] = []
    for key, default in SSHD_DEFAULTS.items():
        directive = directives.get(key)
        if effective is not None and key in effective:
            value = _sshd_norm(effective[key])
            if directive is None:
                actual = f"{value} (default)"
                evidence = "sshd -T (effective); keyword not set, OpenSSH default"
            elif _sshd_norm(directive.value) == value:
                actual = directive.value
                evidence = f"sshd -T (effective); set at {directive.where}"
            else:
                actual = value
                evidence = (
                    f"sshd -T (effective); static parse found {directive.value!r} "
                    f"at {directive.where}"
                )
        elif directive is not None:
            value = directive.value
            actual = value
            evidence = directive.where
        else:
            value = default
            actual = f"{value} (default)"
            evidence = "keyword not set; OpenSSH compiled-in default"
        canonical = SSHD_CANONICAL[key]
        results.append(
            CheckResult(
                control_id=f"ssh.{canonical}",
                category="ssh",
                title=f"sshd {canonical}",
                expected=_ssh_expected(key, limits),
                actual=actual,
                status=PASS if _ssh_value_ok(key, value, limits) else FAIL,
                remediation=f"Set '{canonical} {_ssh_fix_value(key, limits)}' in sshd_config",
                severity=SSHD_SEVERITY[key],
                evidence=evidence,
                location=directive.path if directive else _posix(config_path),
                line=directive.line if directive else 0,
            )
        )
    return results


def _ssh_expected(key: str, limits: Limits = DEFAULT_LIMITS) -> str:
    return {
        "permitrootlogin": "no",
        "passwordauthentication": "no",
        "x11forwarding": "no",
        "permitemptypasswords": "no",
        "maxauthtries": f"<= {limits.ssh_max_auth_tries}",
        "clientaliveinterval": "> 0",
    }[key]


def _ssh_fix_value(key: str, limits: Limits = DEFAULT_LIMITS) -> str:
    return {
        "maxauthtries": str(limits.ssh_max_auth_tries),
        "clientaliveinterval": "300",
    }.get(key, "no")


def _ssh_value_ok(key: str, value: str, limits: Limits = DEFAULT_LIMITS) -> bool:
    value = value.strip().lower()
    if key in ("maxauthtries", "clientaliveinterval"):
        match = re.match(r"^(\d+)", value)
        if not match:
            return False
        number = int(match.group(1))
        return number <= limits.ssh_max_auth_tries if key == "maxauthtries" else number > 0
    return value == "no"


# --------------------------------------------------------------------------------------
# Firewall
# --------------------------------------------------------------------------------------


def check_firewall(runner: CommandRunner = run_command) -> CheckResult:
    """A host firewall is active: ``ufw`` active, ``firewalld`` running, or an nftables
    ruleset with an input/prerouting hook."""
    evidence: list[str] = []

    ufw = runner(["ufw", "status"])
    if ufw is not None and ufw.ok:
        first = ufw.stdout.strip().splitlines()[0] if ufw.stdout.strip() else ""
        if re.search(r"^Status:\s*active\b", ufw.stdout, re.MULTILINE):
            return _fw_result(PASS, "ufw: active", "/etc/ufw/ufw.conf")
        evidence.append(f"ufw: {first.split(':', 1)[-1].strip() or 'unknown'}")
    elif ufw is not None:
        evidence.append("ufw: unreadable (needs root?)")

    firewalld = runner(["firewall-cmd", "--state"])
    if firewalld is not None:
        state = (firewalld.stdout.strip() or firewalld.stderr.strip()).splitlines()
        state_text = state[0] if state else "unknown"
        if firewalld.ok and state_text == "running":
            return _fw_result(PASS, "firewalld: running", "/etc/firewalld/firewalld.conf")
        evidence.append(f"firewalld: {state_text}")

    nft = runner(["nft", "list", "ruleset"])
    if nft is not None and nft.ok:
        if re.search(r"\bhook\s+(input|prerouting)\b", nft.stdout):
            return _fw_result(PASS, "nftables: input hook present", "/etc/nftables.conf")
        evidence.append("nftables: no input chains")
    elif nft is not None:
        evidence.append("nftables: unreadable (needs root?)")

    if ufw is not None:
        location = "/etc/ufw/ufw.conf"
    elif firewalld is not None:
        location = "/etc/firewalld/firewalld.conf"
    else:
        location = "/etc/nftables.conf"
    if ufw is None and firewalld is None and nft is None:
        return _fw_result(SKIP, None, "")
    if all("unreadable" in e for e in evidence):
        return _fw_result(SKIP, "; ".join(evidence), location)
    return _fw_result(FAIL, "; ".join(evidence) or "inactive", location)


def _fw_result(status: str, actual: str | None, location: str) -> CheckResult:
    return CheckResult(
        control_id="firewall.active",
        category="firewall",
        title="Host firewall active (ufw, firewalld or nftables)",
        expected="active",
        actual=actual,
        status=status,
        remediation="Debian/Ubuntu: 'ufw default deny incoming && ufw allow OpenSSH "
        "&& ufw enable'; RHEL/SUSE: 'systemctl enable --now firewalld'",
        severity="HIGH",
        evidence=actual or "none of ufw, firewalld or nft is installed",
        location=location,
    )


# --------------------------------------------------------------------------------------
# SUID / SGID surface
# --------------------------------------------------------------------------------------

SUID_SCAN_DIRS: tuple[str, ...] = ("/usr/bin", "/usr/sbin", "/bin", "/sbin")

#: Binaries that legitimately carry SUID/SGID bits on stock Debian/Ubuntu, RHEL-family,
#: SUSE and Alpine installations.
SUID_ALLOWLIST: frozenset[str] = frozenset(
    {
        "bbsuid",
        "doas",
        "grub2-set-bootflag",
        "lockdev",
        "mount.ecryptfs_private",
        "newrole",
        "pam_timestamp_check",
        "postdrop",
        "postqueue",
        "unix2_chkpwd",
        "userhelper",
        "usernetctl",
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
                severity="HIGH",
                evidence="no scannable binary directories",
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
            severity="HIGH",
            evidence="scanned " + ", ".join(str(d) for d in existing),
            location=unexpected[0] if unexpected else "",
        ),
        unexpected,
    )


# --------------------------------------------------------------------------------------
# AppArmor (mandatory access control)
# --------------------------------------------------------------------------------------

APPARMOR_ENABLED_PATH = Path("module/apparmor/parameters/enabled")
APPARMOR_PROFILES_PATH = Path("kernel/security/apparmor/profiles")
_AA_PROFILE_RE = re.compile(r"^(?P<name>.+) \((?P<mode>[A-Za-z-]+)\)$")
_AA_STATUS_RE = re.compile(r"^\s*(\d+) profiles are in ([a-z-]+) mode", re.MULTILINE)


def parse_apparmor_profiles(text: str) -> dict[str, int]:
    """Count loaded profiles per mode from ``/sys/kernel/security/apparmor/profiles``."""
    counts: dict[str, int] = {}
    for line in text.splitlines():
        match = _AA_PROFILE_RE.match(line.strip())
        if match:
            mode = match.group("mode").lower()
            counts[mode] = counts.get(mode, 0) + 1
    return counts


def parse_aa_status(text: str) -> dict[str, int] | None:
    """Count profiles per mode from ``aa-status --json`` or plain ``aa-status`` output."""
    text = text.strip()
    if text.startswith("{"):
        try:
            data = json.loads(text)
        except ValueError:
            return None
        profiles = data.get("profiles") if isinstance(data, dict) else None
        if not isinstance(profiles, dict):
            return None
        counts: dict[str, int] = {}
        for mode in profiles.values():
            key = str(mode).lower()
            counts[key] = counts.get(key, 0) + 1
        return counts
    matches = _AA_STATUS_RE.findall(text)
    if not matches:
        return None
    return {mode: int(count) for count, mode in matches}


def _apparmor_profiles(
    sys_root: Path, runner: CommandRunner | None
) -> tuple[dict[str, int] | None, str]:
    path = sys_root / APPARMOR_PROFILES_PATH
    text = _read_text(path)
    if text is not None:
        return parse_apparmor_profiles(text), _posix(path)
    if runner is not None and sys_root == DEFAULT_SYS:
        for args in (["aa-status", "--json"], ["aa-status"]):
            result = runner(args)
            if result is not None and result.ok:
                counts = parse_aa_status(result.stdout)
                if counts is not None:
                    return counts, " ".join(args)
    return None, f"{_posix(path)} unreadable (run as root)"


def check_apparmor(
    sys_root: Path = DEFAULT_SYS, runner: CommandRunner | None = run_command
) -> list[CheckResult]:
    """AppArmor must be enabled and its loaded profiles must enforce (none in complain).

    ``aa-status`` is only consulted for the live ``/sys`` tree, never for fixtures.
    """
    enabled_path = sys_root / APPARMOR_ENABLED_PATH
    profiles_path = sys_root / APPARMOR_PROFILES_PATH
    enabled_remediation = (
        "apt-get install apparmor apparmor-utils && systemctl enable --now apparmor; "
        "keep 'apparmor=1 security=apparmor' on the kernel command line"
    )
    enforce_remediation = (
        "Load profiles and switch complain-mode profiles to enforce: "
        "aa-enforce /etc/apparmor.d/<profile>"
    )
    enabled_title = "AppArmor LSM enabled"
    enforce_title = "AppArmor profiles enforce (none in complain mode)"
    enforce_expected = ">= 1 enforce, 0 complain"

    def enforce_result(status: str, actual: str | None, evidence: str) -> CheckResult:
        return CheckResult(
            control_id="apparmor.enforce",
            category="apparmor",
            title=enforce_title,
            expected=enforce_expected,
            actual=actual,
            status=status,
            remediation=enforce_remediation,
            severity="MEDIUM",
            evidence=evidence,
            location=_posix(profiles_path),
        )

    if not (sys_root / "module").is_dir():
        reason = f"{_posix(sys_root / 'module')} not available (no sysfs)"
        return [
            CheckResult(
                control_id="apparmor.enabled",
                category="apparmor",
                title=enabled_title,
                expected="Y",
                actual=None,
                status=SKIP,
                remediation=enabled_remediation,
                severity="HIGH",
                evidence=reason,
            ),
            enforce_result(SKIP, None, reason),
        ]

    raw = _read_text(enabled_path)
    enabled = raw is not None and raw.strip().upper() in {"Y", "1"}
    results = [
        CheckResult(
            control_id="apparmor.enabled",
            category="apparmor",
            title=enabled_title,
            expected="Y",
            actual="not loaded" if raw is None else raw.strip(),
            status=PASS if enabled else FAIL,
            remediation=enabled_remediation,
            severity="HIGH",
            evidence=_posix(enabled_path)
            if raw is not None
            else f"{_posix(enabled_path)} missing (AppArmor not built in or not loaded)",
            location=_posix(enabled_path),
            line=1 if raw is not None else 0,
        )
    ]

    if not enabled:
        results.append(
            enforce_result(
                FAIL, "AppArmor not enabled", "AppArmor LSM is disabled, so no profile can enforce"
            )
        )
        return results

    counts, source = _apparmor_profiles(sys_root, runner)
    if counts is None:
        results.append(enforce_result(SKIP, None, source))
        return results
    n_enforce = counts.get("enforce", 0)
    n_complain = counts.get("complain", 0)
    n_other = sum(counts.values()) - n_enforce - n_complain
    results.append(
        enforce_result(
            PASS if n_enforce >= 1 and n_complain == 0 else FAIL,
            f"{n_complain} in complain mode" if n_enforce else "no profiles in enforce mode",
            f"{n_enforce} enforce / {n_complain} complain / {n_other} other ({source})",
        )
    )
    return results


# --------------------------------------------------------------------------------------
# SELinux and MAC selection
# --------------------------------------------------------------------------------------

LSM_PATH = Path("kernel/security/lsm")
SELINUXFS_PATH = Path("fs/selinux")


def active_lsms(sys_root: Path = DEFAULT_SYS) -> list[str] | None:
    """Active Linux security modules (``/sys/kernel/security/lsm``); ``None`` if unreadable."""
    text = _read_text(sys_root / LSM_PATH)
    return None if text is None else [t for t in text.strip().split(",") if t]


def _selinux_config(path: Path) -> tuple[str, int] | None:
    text = _read_text(path)
    if text is None:
        return None
    found: tuple[str, int] | None = None
    for lineno, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if line.startswith("SELINUX="):
            found = (line.split("=", 1)[1].strip().strip("\"'").lower(), lineno)
    return found


def check_selinux(sys_root: Path = DEFAULT_SYS, etc_root: Path = DEFAULT_ETC) -> list[CheckResult]:
    """SELinux is enabled, enforcing now, and configured to enforce after reboot."""
    selinuxfs = sys_root / SELINUXFS_PATH
    config_path = etc_root / "selinux" / "config"
    enable_fix = "Install selinux-policy-targeted and set SELINUX=enforcing in /etc/selinux/config"

    def result(
        control_id: str,
        title: str,
        expected: str,
        actual: str | None,
        status: str,
        evidence: str,
        location: str,
        line: int = 0,
        severity: str = "HIGH",
    ) -> CheckResult:
        return CheckResult(
            control_id=control_id,
            category="selinux",
            title=title,
            expected=expected,
            actual=actual,
            status=status,
            remediation=enable_fix if control_id != "selinux.enforcing" else "setenforce 1",
            severity=severity,
            evidence=evidence,
            location=location,
            line=line,
        )

    if not (sys_root / "fs").is_dir():
        reason = f"{_posix(sys_root / 'fs')} not available (no sysfs)"
        return [
            result("selinux.enabled", "SELinux enabled", "enabled", None, SKIP, reason, ""),
            result("selinux.enforcing", "SELinux enforcing", "1", None, SKIP, reason, ""),
            result(
                "selinux.config",
                "SELinux enforcing at boot",
                "SELINUX=enforcing",
                None,
                SKIP,
                reason,
                "",
                severity="MEDIUM",
            ),
        ]

    enforce_raw = _read_text(selinuxfs / "enforce")
    enforce_path = _posix(selinuxfs / "enforce")
    checks = [
        result(
            "selinux.enabled",
            "SELinux enabled",
            "enabled",
            "enabled" if enforce_raw is not None else "disabled (selinuxfs not mounted)",
            PASS if enforce_raw is not None else FAIL,
            _posix(selinuxfs) if enforce_raw is not None else f"{_posix(selinuxfs)} not mounted",
            enforce_path,
        )
    ]
    if enforce_raw is None:
        checks.append(
            result(
                "selinux.enforcing",
                "SELinux enforcing",
                "1",
                "SELinux not enabled",
                FAIL,
                "SELinux is disabled, so nothing is enforced",
                enforce_path,
            )
        )
    else:
        mode = enforce_raw.strip()
        checks.append(
            result(
                "selinux.enforcing",
                "SELinux enforcing",
                "1",
                mode if mode == "1" else f"{mode} (permissive)",
                PASS if mode == "1" else FAIL,
                enforce_path,
                enforce_path,
                1,
            )
        )
    config = _selinux_config(config_path)
    checks.append(
        result(
            "selinux.config",
            "SELinux enforcing at boot",
            "SELINUX=enforcing",
            "missing" if config is None else f"SELINUX={config[0]}",
            PASS if config is not None and config[0] == "enforcing" else FAIL,
            f"{_posix(config_path)}:{config[1]}" if config else f"{_posix(config_path)} missing",
            _posix(config_path),
            config[1] if config else 0,
            severity="MEDIUM",
        )
    )
    return checks


def check_mac(
    sys_root: Path = DEFAULT_SYS,
    etc_root: Path = DEFAULT_ETC,
    runner: CommandRunner | None = run_command,
    family: str = FAMILY_DEBIAN,
) -> list[CheckResult]:
    """Audit the mandatory access control LSM in use.

    The active LSM list decides (SELinux wins over AppArmor). If neither is active
    or the list is unreadable, the family default is audited (AppArmor on Debian,
    Ubuntu and SUSE; SELinux on RHEL-family, Azure Linux and openEuler), so a host
    whose MAC is switched off fails the check for the module it should run. Families
    without a default MAC get a single ``mac.lsm`` control.
    """
    lsms = active_lsms(sys_root)
    if lsms is not None:
        if "selinux" in lsms:
            return check_selinux(sys_root, etc_root)
        if "apparmor" in lsms:
            return check_apparmor(sys_root, runner)
    expected = EXPECTED_MAC.get(family)
    if expected == "selinux":
        return check_selinux(sys_root, etc_root)
    if expected == "apparmor":
        return check_apparmor(sys_root, runner)
    lsm_path = _posix(sys_root / LSM_PATH)
    return [
        CheckResult(
            control_id="mac.lsm",
            category="mac",
            title="A mandatory access control LSM (AppArmor or SELinux) is active",
            expected="apparmor or selinux",
            actual=None if lsms is None else ",".join(lsms) or "none",
            status=SKIP if lsms is None else FAIL,
            remediation="Enable AppArmor or SELinux for this distribution",
            severity="MEDIUM",
            evidence=f"{lsm_path} unreadable" if lsms is None else lsm_path,
            location=lsm_path,
        )
    ]


# --------------------------------------------------------------------------------------
# Unattended security upgrades (APT)
# --------------------------------------------------------------------------------------

APT_UPDATE_KEY = "APT::Periodic::Update-Package-Lists"
APT_UNATTENDED_KEY = "APT::Periodic::Unattended-Upgrade"
_APT_PART_NAME_RE = re.compile(r"^[A-Za-z0-9_.\-]+$")


@dataclass(frozen=True)
class AptSetting:
    key: str
    value: str
    path: str
    line: int

    @property
    def where(self) -> str:
        return f"{self.path}:{self.line}"


def _apt_tokens(text: str) -> list[tuple[str, int]]:
    """Tokenise apt.conf syntax: quoted strings, ``{ } ;`` and bare words.

    Strips ``//`` and ``/* */`` comments and ``#`` lines (comments and the
    ``#include``/``#clear`` directives, which are not evaluated).
    """
    tokens: list[tuple[str, int]] = []
    in_block = False
    for lineno, line in enumerate(text.splitlines(), start=1):
        if not in_block and line.lstrip().startswith("#"):
            continue
        i, n = 0, len(line)
        while i < n:
            if in_block:
                end = line.find("*/", i)
                if end < 0:
                    break
                in_block, i = False, end + 2
                continue
            ch = line[i]
            if ch.isspace():
                i += 1
            elif line.startswith("//", i):
                break
            elif line.startswith("/*", i):
                in_block, i = True, i + 2
            elif ch == '"':
                end = line.find('"', i + 1)
                end = n - 1 if end < 0 else end
                tokens.append((line[i : end + 1], lineno))
                i = end + 1
            elif ch in "{};":
                tokens.append((ch, lineno))
                i += 1
            else:
                j = i
                while j < n and not line[j].isspace() and line[j] not in '{};"':
                    if line.startswith("//", j) or line.startswith("/*", j):
                        break
                    j += 1
                tokens.append((line[i:j], lineno))
                i = j
    return tokens


def parse_apt_conf(text: str, path: str = "") -> list[AptSetting]:
    """Parse apt.conf syntax (flat ``A::B "v";`` and nested ``A { B "v"; };`` scopes)."""
    tokens = _apt_tokens(text)
    settings: list[AptSetting] = []
    scope: list[str] = []
    i = 0
    while i < len(tokens):
        token, lineno = tokens[i]
        if token == "}":
            if scope:
                scope.pop()
            i += 1
            continue
        if token in ("{", ";") or token.startswith('"'):
            i += 1  # stray punctuation or an anonymous list element
            continue
        following = tokens[i + 1][0] if i + 1 < len(tokens) else ";"
        if following == "{":
            scope.append(token)
            i += 2
            continue
        if following.startswith('"'):
            value = following[1:-1] if following.endswith('"') else following[1:]
            settings.append(AptSetting("::".join([*scope, token]), value, path, lineno))
            i += 2
            continue
        i += 1
    return settings


def apt_conf_files(apt_dir: Path) -> list[Path]:
    """Files APT reads, in order: ``apt.conf.d`` parts (sorted) then ``apt.conf``.

    Parts are used only if their name is ``[A-Za-z0-9_.-]+`` with no extension
    or a ``.conf`` extension, matching APT's own filter.
    """
    files: list[Path] = []
    parts_dir = apt_dir / "apt.conf.d"
    if parts_dir.is_dir():
        for part in sorted(parts_dir.iterdir(), key=lambda p: p.name):
            name = part.name
            if not part.is_file() or not _APT_PART_NAME_RE.match(name):
                continue
            if "." in name and not name.endswith(".conf"):
                continue
            files.append(part)
    main = apt_dir / "apt.conf"
    if main.is_file():
        files.append(main)
    return files


def effective_apt_settings(apt_dir: Path) -> dict[str, AptSetting]:
    """Evaluate APT configuration files with **last-value-wins** semantics.

    Keys are case-insensitive and returned lowercased.
    """
    effective: dict[str, AptSetting] = {}
    for path in apt_conf_files(apt_dir):
        text = _read_text(path)
        if text is None:
            continue
        for setting in parse_apt_conf(text, _posix(path)):
            effective[setting.key.lower()] = setting
    return effective


def apt_config_dump(runner: CommandRunner) -> dict[str, str] | None:
    """Effective APT configuration from ``apt-config dump`` (lowercased keys)."""
    result = runner(["apt-config", "dump"])
    if result is None or not result.ok:
        return None
    values: dict[str, str] = {}
    for line in result.stdout.splitlines():
        match = re.match(r'^(\S+)\s+"(.*)";\s*$', line)
        if match:
            values[match.group(1).lower()] = match.group(2)
    return values


def check_unattended_upgrades(
    apt_dir: Path = DEFAULT_APT_DIR,
    runner: CommandRunner | None = run_command,
    unattended_bin: Path = DEFAULT_UNATTENDED_BIN,
) -> list[CheckResult]:
    """Automatic security updates: both APT::Periodic keys must be ``"1"`` (daily).

    Uses ``apt-config dump`` for the live ``/etc/apt`` (authoritative effective
    value) and the last-wins file parser otherwise; the parser always supplies
    the file:line that set the value.
    """
    specs = (
        (
            APT_UPDATE_KEY,
            "apt.update-package-lists",
            "APT package lists refreshed daily",
            "MEDIUM",
        ),
        (
            APT_UNATTENDED_KEY,
            "apt.unattended-upgrade",
            "Unattended security upgrades enabled",
            "HIGH",
        ),
    )
    remediation = (
        "apt-get install unattended-upgrades and set "
        f'{APT_UPDATE_KEY} "1"; {APT_UNATTENDED_KEY} "1"; in /etc/apt/apt.conf.d/'
    )
    if not apt_dir.is_dir():
        reason = f"{_posix(apt_dir)} not found (not an APT-based system)"
        return [
            CheckResult(
                control_id=control_id,
                category="patching",
                title=title,
                expected="1",
                actual=None,
                status=SKIP,
                remediation=remediation,
                severity=severity,
                evidence=reason,
            )
            for _, control_id, title, severity in specs
        ]

    parsed = effective_apt_settings(apt_dir)
    dump = apt_config_dump(runner) if runner is not None and apt_dir == DEFAULT_APT_DIR else None
    results: list[CheckResult] = []
    for key, control_id, title, severity in specs:
        setting = parsed.get(key.lower())
        if dump is not None:
            value = dump.get(key.lower())
            evidence = "apt-config dump"
            if setting is not None and setting.value == value:
                evidence += f"; set at {setting.where}"
        else:
            value = setting.value if setting is not None else None
            evidence = (
                setting.where
                if setting is not None
                else f"not set in {_posix(apt_dir / 'apt.conf.d')}"
            )
        enabled = value is not None and value.strip() == "1"
        actual = "unset (APT default 0)" if value is None else value
        if enabled and key == APT_UNATTENDED_KEY and not unattended_bin.exists():
            enabled = False
            actual = f"{value} (unattended-upgrades not installed)"
            evidence += f"; {_posix(unattended_bin)} missing"
        results.append(
            CheckResult(
                control_id=control_id,
                category="patching",
                title=title,
                expected="1",
                actual=actual,
                status=PASS if enabled else FAIL,
                remediation=remediation,
                severity=severity,
                evidence=evidence,
                location=setting.path
                if setting is not None
                else _posix(apt_dir / "apt.conf.d" / "20auto-upgrades"),
                line=setting.line if setting is not None else 0,
            )
        )
    return results


# --------------------------------------------------------------------------------------
# Automatic security updates: dnf, zypper and per-family dispatch
# --------------------------------------------------------------------------------------

DNF_TIMERS: tuple[str, ...] = (
    "dnf-automatic-install.timer",
    "dnf-automatic.timer",
    "dnf5-automatic.timer",
)
_TRUTHY = frozenset({"yes", "true", "1", "on"})


def _ini_value(path: Path, section: str, key: str) -> tuple[str, int] | None:
    """Last ``key = value`` inside ``[section]`` of an INI file, with its line number."""
    text = _read_text(path)
    if text is None:
        return None
    current = ""
    found: tuple[str, int] | None = None
    for lineno, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line[0] in "#;":
            continue
        if line.startswith("[") and line.endswith("]"):
            current = line[1:-1].strip().lower()
        elif current == section and "=" in line:
            name, _, value = line.partition("=")
            if name.strip().lower() == key:
                found = (value.strip(), lineno)
    return found


def _timer_enabled(runner: CommandRunner, timer: str) -> bool | None:
    result = runner(["systemctl", "is-enabled", timer])
    if result is None:
        return None
    return result.stdout.strip() == "enabled"


def check_dnf_automatic(
    etc_root: Path = DEFAULT_ETC, runner: CommandRunner = run_command
) -> CheckResult:
    """dnf-automatic installs updates: ``dnf-automatic-install.timer`` enabled, or a
    dnf(5)-automatic timer enabled with ``[commands] apply_updates = yes``."""
    configs = [
        etc_root / "dnf" / "automatic.conf",
        etc_root / "dnf" / "dnf5-plugins" / "automatic.conf",
    ]
    apply_value: str | None = None
    location, line = _posix(configs[0]), 0
    for config in configs:  # the dnf5 drop-in overrides the dnf4 file
        found = _ini_value(config, "commands", "apply_updates")
        if found is not None:
            apply_value, location, line = found[0], _posix(config), found[1]
    where = f"{location}:{line}" if line else ""
    remediation = (
        "dnf install dnf-automatic; set 'apply_updates = yes' in /etc/dnf/automatic.conf; "
        "systemctl enable --now dnf-automatic.timer"
    )
    enabled: list[str] = []
    for timer in DNF_TIMERS:
        state = _timer_enabled(runner, timer)
        if state is None:
            return CheckResult(
                control_id="dnf.automatic-updates",
                category="patching",
                title="dnf-automatic installs security updates",
                expected="timer enabled + apply_updates = yes",
                actual=None,
                status=SKIP,
                remediation=remediation,
                severity="HIGH",
                evidence="systemctl unavailable: timer state unknown",
                location=location,
                line=line,
            )
        if state:
            enabled.append(timer)
    applies = apply_value is not None and apply_value.lower() in _TRUTHY
    ok = "dnf-automatic-install.timer" in enabled or (bool(enabled) and applies)
    actual = (", ".join(enabled) + " enabled") if enabled else "no dnf-automatic timer enabled"
    actual += (
        f"; apply_updates={apply_value}" if apply_value is not None else "; apply_updates unset"
    )
    return CheckResult(
        control_id="dnf.automatic-updates",
        category="patching",
        title="dnf-automatic installs security updates",
        expected="timer enabled + apply_updates = yes",
        actual=actual,
        status=PASS if ok else FAIL,
        remediation=remediation,
        severity="HIGH",
        evidence=f"systemctl is-enabled {', '.join(DNF_TIMERS)}"
        + (f"; apply_updates set at {where}" if where else ""),
        location=location,
        line=line,
    )


def _sysconfig_value(path: Path, key: str) -> tuple[str, int] | None:
    text = _read_text(path)
    if text is None:
        return None
    found: tuple[str, int] | None = None
    for lineno, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if line.startswith(f"{key}="):
            found = (line.split("=", 1)[1].strip().strip("\"'"), lineno)
    return found


def check_zypper_automatic(
    etc_root: Path = DEFAULT_ETC, runner: CommandRunner = run_command
) -> CheckResult:
    """SUSE: YaST automatic online update (AOU) cron job or ``transactional-update.timer``."""
    aou_path = etc_root / "sysconfig" / "automatic_online_update"
    aou = _sysconfig_value(aou_path, "AOU_ENABLE_CRONJOB")
    timer = _timer_enabled(runner, "transactional-update.timer")
    aou_on = aou is not None and aou[0].lower() == "true"
    if aou_on or timer:
        status = PASS
    elif timer is None and aou is None:
        status = SKIP
    else:
        status = FAIL
    parts = [f"AOU_ENABLE_CRONJOB={aou[0]}" if aou else "AOU not configured"]
    parts.append(
        "transactional-update.timer: "
        + ("unknown (no systemctl)" if timer is None else "enabled" if timer else "not enabled")
    )
    return CheckResult(
        control_id="zypper.automatic-updates",
        category="patching",
        title="Automatic security updates enabled (YaST AOU or transactional-update)",
        expected="enabled",
        actual="; ".join(parts),
        status=status,
        remediation="yast2 online_update_configuration (enable automatic online update), "
        "or systemctl enable --now transactional-update.timer on transactional systems",
        severity="HIGH",
        evidence=f"{_posix(aou_path)}:{aou[1]}" if aou else f"{_posix(aou_path)} missing",
        location=_posix(aou_path),
        line=aou[1] if aou else 0,
    )


def check_automatic_updates(
    family: str = FAMILY_DEBIAN,
    *,
    apt_dir: Path = DEFAULT_APT_DIR,
    etc_root: Path = DEFAULT_ETC,
    runner: CommandRunner = run_command,
    unattended_bin: Path = DEFAULT_UNATTENDED_BIN,
) -> list[CheckResult]:
    """Dispatch to the family's update mechanism (apt, dnf or zypper)."""
    mechanism = UPDATE_MECHANISM.get(family, "none")
    if mechanism == "apt":
        return check_unattended_upgrades(apt_dir, runner, unattended_bin)
    if mechanism == "dnf":
        return [check_dnf_automatic(etc_root, runner)]
    if mechanism == "zypper":
        return [check_zypper_automatic(etc_root, runner)]
    return [
        CheckResult(
            control_id="updates.automatic",
            category="patching",
            title="Automatic security updates enabled",
            expected="enabled",
            actual=None,
            status=SKIP,
            remediation="Schedule regular security updates with the distribution's package manager",
            severity="HIGH",
            evidence=f"no automatic-update check is defined for the '{family}' family",
        )
    ]


# --------------------------------------------------------------------------------------
# Mount hardening
# --------------------------------------------------------------------------------------

MOUNT_TARGETS: tuple[str, ...] = ("/tmp", "/dev/shm")
MOUNT_OPTIONS: tuple[str, ...] = ("nodev", "nosuid", "noexec")
_MOUNT_SEVERITY = {"nodev": "LOW", "nosuid": "MEDIUM", "noexec": "MEDIUM"}
_MOUNT_REMEDIATION = {
    "/tmp": "Mount /tmp as a separate tmpfs, e.g. /etc/fstab: "
    "'tmpfs /tmp tmpfs defaults,rw,nosuid,nodev,noexec,relatime,size=2G 0 0'",
    "/dev/shm": "Add 'tmpfs /dev/shm tmpfs defaults,rw,nosuid,nodev,noexec,relatime 0 0' "
    "to /etc/fstab, then 'mount -o remount /dev/shm'",
}


@dataclass(frozen=True)
class MountEntry:
    device: str
    mountpoint: str
    fstype: str
    options: tuple[str, ...]
    line: int


def _unescape_mount(field_value: str) -> str:
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), field_value)


def parse_proc_mounts(text: str) -> dict[str, MountEntry]:
    """Parse ``/proc/mounts``; the last entry for a mountpoint is the visible one."""
    mounts: dict[str, MountEntry] = {}
    for lineno, line in enumerate(text.splitlines(), start=1):
        parts = line.split()
        if len(parts) < 4:
            continue
        mountpoint = _unescape_mount(parts[1])
        mounts[mountpoint] = MountEntry(
            device=_unescape_mount(parts[0]),
            mountpoint=mountpoint,
            fstype=parts[2],
            options=tuple(parts[3].split(",")),
            line=lineno,
        )
    return mounts


def check_mounts(proc_root: Path = DEFAULT_PROC) -> list[CheckResult]:
    """``/tmp`` and ``/dev/shm`` must be separate mounts with nodev, nosuid and noexec."""
    path = proc_root / "mounts"
    text = _read_text(path)
    results: list[CheckResult] = []
    mounts = parse_proc_mounts(text) if text is not None else {}
    for target in MOUNT_TARGETS:
        entry = mounts.get(target)
        for option in MOUNT_OPTIONS:
            if text is None:
                status, actual = SKIP, None
                evidence = f"{_posix(path)} unreadable"
            elif entry is None:
                status, actual = FAIL, "not a separate mount"
                evidence = f"{_posix(path)}: no entry for {target}"
            else:
                present = option in entry.options
                status, actual = (PASS, "set") if present else (FAIL, "missing")
                evidence = (
                    f"{_posix(path)}:{entry.line}: {entry.device} {target} {entry.fstype} "
                    f"{','.join(entry.options)}"
                )
            results.append(
                CheckResult(
                    control_id=f"mount.{target}.{option}",
                    category="filesystem",
                    title=f"{target} mounted with {option}",
                    expected="set",
                    actual=actual,
                    status=status,
                    remediation=_MOUNT_REMEDIATION[target],
                    severity=_MOUNT_SEVERITY[option],
                    evidence=evidence,
                    location=_posix(path),
                    line=entry.line if entry is not None else 0,
                )
            )
    return results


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


_TCP_LISTEN = "0A"
_UDP_UNCONNECTED = "07"


def _proc_net_endpoint(token: str) -> tuple[str, int] | None:
    """Decode a ``/proc/net`` ``HEXADDR:HEXPORT`` pair (addresses are little-endian words)."""
    host_hex, _, port_hex = token.partition(":")
    try:
        raw = bytes.fromhex(host_hex)
        port = int(port_hex, 16)
    except ValueError:
        return None
    if len(raw) == 4:
        address: ipaddress.IPv4Address | ipaddress.IPv6Address = ipaddress.IPv4Address(raw[::-1])
    elif len(raw) == 16:
        address = ipaddress.IPv6Address(b"".join(raw[i : i + 4][::-1] for i in range(0, 16, 4)))
        if address.ipv4_mapped is not None:
            address = address.ipv4_mapped
    else:
        return None
    return str(address), port


def parse_proc_net(text: str, protocol: str) -> list[tuple[str, int, int]]:
    """Listening endpoints from ``/proc/net/{tcp,tcp6,udp,udp6}`` as ``(address, port, inode)``.

    TCP sockets count when in LISTEN state; UDP sockets when unconnected
    (state 07 with a zero remote address), matching ``ss -tuln``.
    """
    rows: list[tuple[str, int, int]] = []
    for line in text.splitlines()[1:]:
        cols = line.split()
        if len(cols) < 10:
            continue
        local, remote, state, inode = cols[1], cols[2], cols[3].upper(), cols[9]
        if protocol == "tcp" and state != _TCP_LISTEN:
            continue
        if protocol == "udp" and (state != _UDP_UNCONNECTED or not remote.endswith(":0000")):
            continue
        endpoint = _proc_net_endpoint(local)
        if endpoint is not None and inode.isdigit():
            rows.append((endpoint[0], endpoint[1], int(inode)))
    return rows


def socket_owners(proc_root: Path = DEFAULT_PROC) -> dict[int, tuple[str, int]]:
    """Map socket inodes to ``(command, pid)`` via ``/proc/<pid>/fd`` (best effort)."""
    owners: dict[int, tuple[str, int]] = {}
    try:
        entries = sorted(e for e in os.listdir(proc_root) if e.isdigit())
    except OSError:
        return owners
    for pid in entries:
        fd_dir = proc_root / pid / "fd"
        try:
            fds = os.listdir(fd_dir)
        except OSError:
            continue
        comm = (_read_text(proc_root / pid / "comm") or "").strip()
        if not comm:
            continue
        for fd in fds:
            try:
                target = os.readlink(fd_dir / fd)
            except OSError:
                continue
            match = re.fullmatch(r"socket:\[(\d+)\]", target)
            if match:
                owners.setdefault(int(match.group(1)), (comm, int(pid)))
    return owners


def collect_proc_net_sockets(proc_root: Path = DEFAULT_PROC) -> list[ListeningSocket] | None:
    """Listening sockets straight from ``/proc/net`` when ``ss`` is not installed."""
    rows: list[tuple[str, str, int, int]] = []
    readable = False
    for protocol, names in (("tcp", ("tcp", "tcp6")), ("udp", ("udp", "udp6"))):
        for name in names:
            text = _read_text(proc_root / "net" / name)
            if text is None:
                continue
            readable = True
            rows += [(protocol, a, p, inode) for a, p, inode in parse_proc_net(text, protocol)]
    if not readable:
        return None
    owners = socket_owners(proc_root) if rows else {}
    sockets = {
        ListeningSocket(protocol, address, port, *owners.get(inode, (None, None)))
        for protocol, address, port, inode in rows
    }
    return sorted(sockets, key=lambda s: (s.protocol, s.port, s.address, s.process or ""))


# --------------------------------------------------------------------------------------
# systemd sandboxing
# --------------------------------------------------------------------------------------

#: Debian-style and RHEL/SUSE-style unit names; aliases resolve to one unit via ``Id``.
NETWORK_SERVICES: tuple[str, ...] = (
    "ssh.service",
    "sshd.service",
    "nginx.service",
    "apache2.service",
    "httpd.service",
    "postgresql.service",
    "mysql.service",
    "mysqld.service",
    "mariadb.service",
    "docker.service",
    "redis-server.service",
    "redis.service",
)

_SYSTEMD_PROPS = (
    "Id",
    "LoadState",
    "ActiveState",
    "MainPID",
    "FragmentPath",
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
        unit=props.get("Id") or unit,  # canonical name: sshd.service -> ssh.service on Debian
        load_state=props.get("LoadState", "unknown"),
        active_state=props.get("ActiveState", "unknown"),
        main_pid=main_pid,
        no_new_privileges=props.get("NoNewPrivileges"),
        protect_system=props.get("ProtectSystem"),
        protect_home=props.get("ProtectHome"),
        private_tmp=props.get("PrivateTmp"),
        fragment_path=props.get("FragmentPath", ""),
    )


def collect_services(
    runner: CommandRunner = run_command, units: Sequence[str] = NETWORK_SERVICES
) -> list[ServiceSandbox] | None:
    """Return active units' sandbox settings; ``None`` if systemd is unavailable.

    Aliases (``sshd.service`` -> ``ssh.service``) are reported once, under the
    unit's canonical ``Id``.
    """
    services: dict[str, ServiceSandbox] = {}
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
            services.setdefault(svc.unit, svc)
    if not probe_ok:
        return None
    return [services[name] for name in sorted(services)]


def check_services(services: Sequence[ServiceSandbox]) -> list[CheckResult]:
    results: list[CheckResult] = []
    for svc in services:
        specs = (
            ("NoNewPrivileges", svc.no_new_privileges, {"yes"}, "yes", "MEDIUM"),
            ("ProtectSystem", svc.protect_system, {"strict", "full"}, "strict|full", "MEDIUM"),
            (
                "ProtectHome",
                svc.protect_home,
                {"yes", "read-only", "tmpfs"},
                "yes|read-only",
                "LOW",
            ),
            ("PrivateTmp", svc.private_tmp, {"yes"}, "yes", "LOW"),
        )
        for prop, actual, accepted, expected, severity in specs:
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
                    severity=severity,
                    evidence=f"systemctl show {svc.unit}",
                    location=svc.fragment_path,
                )
            )
    return results


# --------------------------------------------------------------------------------------
# Orchestration
# --------------------------------------------------------------------------------------


def run_hardening_audit(
    *,
    proc_root: Path = DEFAULT_PROC,
    sys_root: Path = DEFAULT_SYS,
    etc_root: Path = DEFAULT_ETC,
    sshd_config: Path = DEFAULT_SSHD_CONFIG,
    apt_dir: Path = DEFAULT_APT_DIR,
    unattended_bin: Path = DEFAULT_UNATTENDED_BIN,
    suid_dirs: Sequence[str | Path] = SUID_SCAN_DIRS,
    runner: CommandRunner = run_command,
    use_sshd_t: bool = True,
    family: str = FAMILY_DEBIAN,
    limits: Limits = DEFAULT_LIMITS,
    root: Path = Path("/"),
    identity: Identity | None = None,
) -> HardeningReport:
    """Run every hardening check for a distribution ``family``.

    Never raises on missing files or binaries. ``family`` selects the MAC module
    expected by default and the automatic-update mechanism (see :mod:`platforms`).
    ``limits`` carries the thresholds a policy file may change. ``root`` and
    ``identity`` are for the laptop and desktop controls (see :mod:`endpoint`).
    """
    from deb_sec_audit.endpoint import run_endpoint_checks  # endpoint imports this module

    report = HardeningReport()
    report.checks.extend(check_sysctl(proc_root))

    ssh_checks = check_sshd(sshd_config, runner=runner if use_sshd_t else None, limits=limits)
    report.checks.extend(ssh_checks)
    if (
        use_sshd_t
        and sshd_config.is_file()
        and not any(c.evidence.startswith("sshd -T") for c in ssh_checks)
    ):
        report.notes.append(
            "sshd -T unavailable or not permitted (run as root for the effective config); "
            "SSH evaluated by static first-match-wins parsing"
        )

    report.checks.append(check_firewall(runner))

    suid_check, unexpected = check_suid(suid_dirs)
    report.checks.append(suid_check)
    report.unexpected_suid = unexpected

    report.checks.extend(check_mac(sys_root, etc_root, runner, family))
    report.checks.extend(
        check_automatic_updates(
            family, apt_dir=apt_dir, etc_root=etc_root, runner=runner, unattended_bin=unattended_bin
        )
    )
    report.checks.extend(check_mounts(proc_root))
    form, endpoint_checks = run_endpoint_checks(
        root=root,
        proc_root=proc_root,
        sys_root=sys_root,
        runner=runner,
        identity=identity,
        limits=limits,
    )
    report.form_factor = form.kind
    report.checks.extend(endpoint_checks)

    sockets = collect_sockets(runner)
    if sockets is None:
        sockets = collect_proc_net_sockets(proc_root)
        if sockets is not None:
            report.notes.append("ss unavailable: listening sockets read from /proc/net")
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
        report.notes.append(f"{_posix(proc_root / 'sys')} unreadable: kernel controls skipped")
    return report
