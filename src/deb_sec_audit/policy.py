"""Organisation policy: thresholds, switched-off controls and waivers (``--policy``).

A policy is a TOML file (``deb-sec-audit init-policy`` writes a commented one)::

    [limits]
    password_min_length = 12        # Windows: win.password.min-length (default 14)

    [controls]
    disabled = ["win.accounts.administrator", "mac.sharing.*"]

    [[waivers]]
    id = "win.bitlocker.system"     # a control id, or a CVE / advisory id
    reason = "Windows Home edition has no BitLocker; lab laptop with no customer data"
    expires = 2027-03-31
    owner = "it-team"               # optional

* **Limits** change the numeric thresholds of a few controls (see :class:`Limits`).
* **Disabled** controls are not evaluated: they are reported as ``SKIP`` and do not
  count towards the score. Patterns use ``*`` and ``?`` wildcards.
* A **waiver** accepts the risk of one failing control, or of one CVE, until its expiry
  date. A waived control is reported as ``WAIVED`` (not counted in the score, not
  remediated); a waived CVE leaves the risk ranking. Once a waiver expires the finding
  counts again, so no exception lasts for ever unnoticed.

Unknown keys are errors, so a typo never silently weakens a policy. The same file
can serve Linux, Windows and macOS: ids that do not exist on this computer are
reported as unused, not rejected.
"""

from __future__ import annotations

import hashlib
import tomllib
from collections.abc import Iterable
from dataclasses import dataclass, field, fields, replace
from datetime import date, datetime
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any

from deb_sec_audit.cve_scanner import CVEScanResult, PackageFinding, Vulnerability
from deb_sec_audit.hardening import FAIL, SKIP, WAIVED, HardeningReport, Limits

#: A waiver expiring within this many days is flagged in the report.
EXPIRY_WARNING_DAYS = 14
#: The evidence of a control the policy switched off (it is reported as SKIP).
DISABLED_EVIDENCE = "disabled by policy"
#: Sane bounds for each limit (inclusive), so a typo cannot disable a control.
LIMIT_BOUNDS: dict[str, tuple[int, int]] = {
    "password_min_length": (1, 128),
    "lockout_threshold_max": (1, 999),
    "patch_max_age_days": (1, 365),
    "signature_max_age_days": (1, 90),
    "screen_lock_max_delay": (0, 3600),
    "screen_idle_max_seconds": (60, 7200),
    "ssh_max_auth_tries": (1, 10),
}
_TOP_LEVEL = {"limits", "controls", "waivers"}
_CONTROLS_KEYS = {"disabled"}
_WAIVER_KEYS = {"id", "reason", "expires", "owner"}


class PolicyError(ValueError):
    """The policy file is unreadable or invalid (the message says where and why)."""


@dataclass(frozen=True)
class Waiver:
    target: str
    reason: str
    expires: date
    owner: str = ""

    def matches(self, identifier: str) -> bool:
        return fnmatchcase(identifier.lower(), self.target.lower())

    def active(self, today: date) -> bool:
        return today <= self.expires

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.target,
            "reason": self.reason,
            "expires": self.expires.isoformat(),
            "owner": self.owner,
        }


@dataclass(frozen=True)
class Policy:
    path: str = ""
    sha256: str = ""
    limits: Limits = field(default_factory=Limits)
    disabled: tuple[str, ...] = ()
    waivers: tuple[Waiver, ...] = ()

    def is_disabled(self, control_id: str) -> bool:
        return any(fnmatchcase(control_id.lower(), p.lower()) for p in self.disabled)


# --------------------------------------------------------------------------------------
# Loading
# --------------------------------------------------------------------------------------


def _expires(value: Any, where: str) -> date:
    if isinstance(value, datetime):
        return value.date()
    if isinstance(value, date):
        return value
    if isinstance(value, str):
        try:
            return date.fromisoformat(value.strip())
        except ValueError:
            pass
    raise PolicyError(f"{where}: 'expires' must be a date such as 2027-03-31")


def parse_policy(text: str, *, path: str = "<policy>") -> Policy:
    """Validate and load policy TOML; raises :class:`PolicyError` with a clear message."""
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise PolicyError(f"{path}: not valid TOML ({exc})") from exc
    unknown = sorted(set(data) - _TOP_LEVEL)
    if unknown:
        raise PolicyError(f"{path}: unknown section(s) {', '.join(unknown)}")

    raw_limits = data.get("limits", {})
    if not isinstance(raw_limits, dict):
        raise PolicyError(f"{path}: [limits] must be a table")
    names = {f.name for f in fields(Limits)}
    unknown = sorted(set(raw_limits) - names)
    if unknown:
        raise PolicyError(
            f"{path}: unknown limit(s) {', '.join(unknown)}; known: {', '.join(sorted(names))}"
        )
    values: dict[str, int] = {}
    for name, value in raw_limits.items():
        low, high = LIMIT_BOUNDS[name]
        if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
            raise PolicyError(f"{path}: limits.{name} must be a whole number from {low} to {high}")
        values[name] = value

    controls = data.get("controls", {})
    if not isinstance(controls, dict):
        raise PolicyError(f"{path}: [controls] must be a table")
    unknown = sorted(set(controls) - _CONTROLS_KEYS)
    if unknown:
        raise PolicyError(f"{path}: unknown key(s) in [controls]: {', '.join(unknown)}")
    disabled = controls.get("disabled", [])
    if not isinstance(disabled, list) or not all(
        isinstance(d, str) and d.strip() for d in disabled
    ):
        raise PolicyError(f"{path}: controls.disabled must be a list of control ids")

    raw_waivers = data.get("waivers", [])
    if not isinstance(raw_waivers, list):
        raise PolicyError(f"{path}: waivers must be an array of tables ([[waivers]])")
    waivers: list[Waiver] = []
    for index, item in enumerate(raw_waivers, start=1):
        where = f"{path}: waiver #{index}"
        if not isinstance(item, dict):
            raise PolicyError(f"{where} must be a table")
        unknown = sorted(set(item) - _WAIVER_KEYS)
        if unknown:
            raise PolicyError(f"{where}: unknown key(s) {', '.join(unknown)}")
        target, reason = item.get("id"), item.get("reason")
        if not isinstance(target, str) or not target.strip():
            raise PolicyError(f"{where}: 'id' (control id or CVE id) is required")
        if not isinstance(reason, str) or len(reason.strip()) < 10:
            raise PolicyError(f"{where} ({target}): 'reason' must explain the accepted risk")
        if "expires" not in item:
            raise PolicyError(f"{where} ({target}): 'expires' is required (waivers must end)")
        owner = item.get("owner", "")
        if not isinstance(owner, str):
            raise PolicyError(f"{where} ({target}): 'owner' must be text")
        waivers.append(
            Waiver(
                target.strip(), " ".join(reason.split()), _expires(item["expires"], where), owner
            )
        )
    return Policy(
        path=path,
        sha256=hashlib.sha256(text.encode("utf-8")).hexdigest(),
        limits=replace(Limits(), **values),
        disabled=tuple(d.strip() for d in disabled),
        waivers=tuple(waivers),
    )


def load_policy(path: Path) -> Policy:
    try:
        # utf-8-sig: Windows PowerShell 5.1 and older Notepad save UTF-8 with a BOM.
        text = path.read_text(encoding="utf-8-sig")
    except OSError as exc:
        raise PolicyError(f"cannot read policy file {path}: {exc}") from exc
    return parse_policy(text, path=str(path))


# --------------------------------------------------------------------------------------
# Applying
# --------------------------------------------------------------------------------------


@dataclass
class PolicyOutcome:
    """What a policy changed in one scan (``policy`` in the JSON report)."""

    policy: Policy
    today: date
    disabled: list[str] = field(default_factory=list)
    waived_controls: list[dict[str, Any]] = field(default_factory=list)
    waived_advisories: list[dict[str, Any]] = field(default_factory=list)
    expired: list[dict[str, Any]] = field(default_factory=list)
    expiring_soon: list[dict[str, Any]] = field(default_factory=list)
    unused: list[str] = field(default_factory=list)

    def left_alone(self, control_ids: Iterable[str]) -> frozenset[str]:
        """The controls a fix script must not change: switched off, or covered by a waiver
        that has not expired, whether they fail now or not."""
        return frozenset(
            cid
            for cid in control_ids
            if self.policy.is_disabled(cid)
            or any(w.matches(cid) and w.active(self.today) for w in self.policy.waivers)
        )

    def notes(self) -> list[str]:
        out = []
        for item in self.expired:
            out.append(
                f"Policy waiver for {item['id']} expired on {item['expires']}: "
                "the finding counts again"
            )
        for item in self.expiring_soon:
            out.append(f"Policy waiver for {item['id']} expires on {item['expires']}")
        if self.unused:
            out.append(
                "Policy entries that matched nothing on this computer: " + ", ".join(self.unused)
            )
        return out

    def to_dict(self) -> dict[str, Any]:
        policy = self.policy
        return {
            "path": policy.path,
            "sha256": policy.sha256,
            "limits": policy.limits.to_dict(),
            "disabled_patterns": list(policy.disabled),
            "disabled_controls": list(self.disabled),
            "waivers": [w.to_dict() for w in policy.waivers],
            "waived_controls": list(self.waived_controls),
            "waived_advisories": list(self.waived_advisories),
            "expired_waivers": list(self.expired),
            "expiring_soon": list(self.expiring_soon),
            "unused": list(self.unused),
        }


def apply_policy(
    policy: Policy,
    hardening: HardeningReport,
    cve: CVEScanResult | None,
    *,
    today: date,
) -> PolicyOutcome:
    """Switch off controls and apply waivers in place; returns what changed."""
    outcome = PolicyOutcome(policy, today)
    used: set[str] = set()

    checks = []
    for check in hardening.checks:
        if policy.is_disabled(check.control_id):
            used.update(
                p for p in policy.disabled if fnmatchcase(check.control_id.lower(), p.lower())
            )
            outcome.disabled.append(check.control_id)
            checks.append(replace(check, status=SKIP, evidence=DISABLED_EVIDENCE))
            continue
        waiver = next((w for w in policy.waivers if w.matches(check.control_id)), None)
        if waiver is not None:
            used.add(waiver.target)
        if waiver is not None and check.status == FAIL:
            entry = {"id": check.control_id, **_waiver_fields(waiver)}
            if waiver.active(today):
                outcome.waived_controls.append(entry)
                checks.append(
                    replace(
                        check,
                        status=WAIVED,
                        evidence=f"{check.evidence}; waived until {waiver.expires.isoformat()}: "
                        f"{waiver.reason}".lstrip("; "),
                    )
                )
                _flag_expiring(outcome, entry, waiver, today)
                continue
            outcome.expired.append(entry)
        checks.append(check)
    hardening.checks = checks

    if cve is not None:
        findings: list[PackageFinding] = []
        for finding in cve.findings:
            kept = []
            for vuln in finding.vulnerabilities:
                left = _waive_advisory(policy, outcome, used, finding.package, vuln, today)
                if left is not None:
                    kept.append(left)
            if kept:
                findings.append(replace(finding, vulnerabilities=tuple(kept)))
        cve.findings = findings

    outcome.unused = sorted(
        {*policy.disabled, *(w.target for w in policy.waivers)} - used, key=str.lower
    )
    return outcome


def _waive_advisory(
    policy: Policy,
    outcome: PolicyOutcome,
    used: set[str],
    package: str,
    vuln: Vulnerability,
    today: date,
) -> Vulnerability | None:
    """Apply the waivers to one advisory; ``None`` when nothing of it is left.

    A waiver names an advisory (all of it) or a CVE. A notice such as an Ubuntu USN
    lists many CVEs: waiving one of them removes only that CVE, so the others stay.
    """

    def waiver_for(identifier: str) -> Waiver | None:
        return next((w for w in policy.waivers if w.matches(identifier)), None)

    def record(entries: list[dict[str, Any]], waived_id: str, waiver: Waiver) -> None:
        entry = {"id": waived_id, "package": package, **_waiver_fields(waiver)}
        if waived_id != vuln.id:
            entry["advisory"] = vuln.id
        if entries is outcome.expired:
            if not any(e["id"] == waived_id for e in entries):
                entries.append(entry)
            return
        entries.append(entry)
        _flag_expiring(outcome, entry, waiver, today)

    whole = waiver_for(vuln.id)
    per_cve = {c: w for c in vuln.cves if (w := waiver_for(c)) is not None}
    used.update(w.target for w in (whole, *per_cve.values()) if w is not None)
    if whole is not None and whole.active(today):
        record(outcome.waived_advisories, vuln.id, whole)
        return None
    if whole is not None:
        record(outcome.expired, vuln.id, whole)
    waived = {c: w for c, w in per_cve.items() if w.active(today)}
    for c, w in per_cve.items():
        if c not in waived:
            record(outcome.expired, c, w)
    if not waived:
        return vuln
    remaining = tuple(c for c in vuln.cves if c not in waived)
    if not remaining:  # every CVE it lists is waived, so the advisory is too
        record(outcome.waived_advisories, vuln.id, next(iter(waived.values())))
        return None
    for c, w in waived.items():
        record(outcome.waived_advisories, c, w)
    return replace(vuln, cves=remaining)


def _waiver_fields(waiver: Waiver) -> dict[str, Any]:
    return {"reason": waiver.reason, "expires": waiver.expires.isoformat(), "owner": waiver.owner}


def _flag_expiring(
    outcome: PolicyOutcome, entry: dict[str, Any], waiver: Waiver, today: date
) -> None:
    if (waiver.expires - today).days <= EXPIRY_WARNING_DAYS and entry not in outcome.expiring_soon:
        outcome.expiring_soon.append(entry)


# --------------------------------------------------------------------------------------
# Template
# --------------------------------------------------------------------------------------

TEMPLATE = """\
# deb-sec-audit policy: your organisation's rules for `deb-sec-audit scan --policy FILE`.
# Every section is optional. Unknown keys are errors, so a typo never weakens the policy.
# One file can serve Linux, Windows and macOS; ids that do not exist on a computer are
# reported as unused.

[limits]
# Numeric thresholds. The values below are the defaults.
password_min_length = 14       # Windows  win.password.min-length
lockout_threshold_max = 5      # Windows  win.lockout.threshold (1..N attempts pass)
patch_max_age_days = 45        # Windows  win.updates.recent
signature_max_age_days = 7     # Windows  win.antivirus.signatures
screen_lock_max_delay = 5      # macOS and Linux  mac.screenlock, desktop.screenlock (seconds)
screen_idle_max_seconds = 900  # Linux    desktop.screenlock: lock after this much idle time
ssh_max_auth_tries = 4         # Linux and macOS  ssh.MaxAuthTries

[controls]
# Controls that do not apply here: reported as SKIP and left out of the score.
# Wildcards: * and ?.  Example: disabled = ["win.accounts.administrator", "mac.sharing.*"]
disabled = []

# A waiver accepts the risk of one failing control or one CVE until a date. It is
# reported as WAIVED (left out of the score and not remediated); once it expires the
# finding counts again. Copy this block once per accepted risk.
#
# [[waivers]]
# id = "win.bitlocker.system"          # control id, or a CVE / advisory id
# reason = "Windows Home has no BitLocker; lab laptop without customer data"
# expires = 2027-03-31
# owner = "it-team"                    # optional
"""
