"""Distro-aware CVE scanner backed by the OSV.dev API and a local SQLite cache.

Linux distributions publish OSV advisories against **source** packages, so every
installed binary package is resolved to its canonical source name and version
before querying OSV:

* dpkg (Debian, Ubuntu): ``${source:Package}`` / ``${source:Version}``;
* rpm (RHEL, Rocky, AlmaLinux, SUSE, openSUSE, Azure Linux, Mageia, openEuler):
  the ``SOURCERPM`` name with the package's ``[epoch:]version-release``;
* apk (Alpine, Wolfi, Chainguard): the ``o:`` origin from the installed database.

The binary name/version is used only when no source is known. A distribution may
span several OSV ecosystems (RHEL ``baseos`` + ``appstream``, SLES modules);
results are unioned. Advisories are attached back to every binary package built
from a source and de-duplicated per binary package, so backports are never missed
or double-counted.
"""

from __future__ import annotations

import json
import math
import os
import re
import sqlite3
import sys
import time
from collections.abc import Callable, Iterable, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx

from deb_sec_audit import __version__
from deb_sec_audit._utils import CommandRunner, run_command, tls_context
from deb_sec_audit.platforms import detect_ecosystems

OSV_API = "https://api.osv.dev/v1"
BATCH_SIZE = 100
CACHE_TTL_SECONDS = 24 * 60 * 60
CACHE_SCHEMA_VERSION = 3
DPKG_FORMAT = "${Package}\\t${Version}\\t${source:Package}\\t${source:Version}\\t${Status}\\n"
RPM_QUERYFORMAT = "%{NAME}\\t%{EPOCHNUM}\\t%{VERSION}\\t%{RELEASE}\\t%{ARCH}\\t%{SOURCERPM}\\n"
APK_INSTALLED_DB = Path("/lib/apk/db/installed")

SEVERITY_ORDER: dict[str, int] = {"UNKNOWN": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
#: Numeric stand-in for a severity label: the midpoint of its CVSS v3 band.
BAND_MIDPOINT: dict[str, float] = {
    "LOW": 2.0,
    "MEDIUM": 5.5,
    "HIGH": 8.0,
    "CRITICAL": 9.5,
    "UNKNOWN": 5.5,
}
_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}")
_DPKG_STATUS_RE = re.compile(r"^(unknown|install|hold|deinstall|purge) (ok|reinstreq) [a-z-]+$")
#: dpkg "want" states whose packages are present on disk when installed.
_INSTALLED_WANTS = frozenset({"install", "hold"})

Clock = Callable[[], float]

# --------------------------------------------------------------------------------------
# Data model
# --------------------------------------------------------------------------------------


@dataclass(frozen=True)
class InstalledPackage:
    """An installed binary package and the source package it was built from."""

    name: str
    version: str
    source: str = ""
    source_version: str = ""

    @property
    def osv_name(self) -> str:
        """Name queried in OSV: the source package, else the binary package."""
        return self.source or self.name

    @property
    def osv_version(self) -> str:
        return self.source_version or self.version

    @property
    def resolution(self) -> str:
        """``source`` when dpkg reported a source package, else ``binary`` (fallback)."""
        return "source" if self.source else "binary"


@dataclass(frozen=True)
class Vulnerability:
    """A normalised advisory (OSV, Microsoft or Apple).

    ``severity_source`` records where the label came from (``distro``, ``vendor``,
    ``cvss``, ``database``, ``inherited`` or ``none``). ``score`` is set only when the
    label was derived from a numeric CVSS score; otherwise :attr:`base_score` uses the
    label's band midpoint, so the number and the label always agree.

    ``exploited`` marks advisories known to be exploited in the wild (CISA KEV or the
    vendor's own flag); ``fixed_in`` names the update that fixes it and ``url`` its
    advisory page, when the source provides them.
    """

    id: str
    severity: str = "UNKNOWN"
    cves: tuple[str, ...] = ()
    summary: str = ""
    modified: str = ""
    severity_source: str = "none"
    score: float | None = None
    cvss_score: float | None = None
    exploited: bool = False
    fixed_in: str = ""
    url: str = ""

    @property
    def base_score(self) -> float:
        return self.score if self.score is not None else BAND_MIDPOINT[self.severity]

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "severity": self.severity,
            "severity_source": self.severity_source,
            "base_score": self.base_score,
            "cvss_score": self.cvss_score,
            "cves": list(self.cves),
            "summary": self.summary,
            "modified": self.modified,
            "exploited": self.exploited,
            "fixed_in": self.fixed_in,
            "url": self.url,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Vulnerability:
        return cls(
            id=str(data["id"]),
            severity=str(data.get("severity", "UNKNOWN")),
            cves=tuple(data.get("cves", ())),
            summary=str(data.get("summary", "")),
            modified=str(data.get("modified", "")),
            severity_source=str(data.get("severity_source", "none")),
            score=data.get("score"),
            cvss_score=data.get("cvss_score"),
            exploited=bool(data.get("exploited", False)),
            fixed_in=str(data.get("fixed_in", "")),
            url=str(data.get("url", "")),
        )


@dataclass(frozen=True)
class PackageFinding:
    """Advisories affecting one installed binary package (deduplicated by ID)."""

    package: str
    version: str
    source: str
    source_version: str
    vulnerabilities: tuple[Vulnerability, ...]
    resolution: str = "source"

    @property
    def max_severity(self) -> str:
        if not self.vulnerabilities:
            return "UNKNOWN"
        return max((v.severity for v in self.vulnerabilities), key=SEVERITY_ORDER.__getitem__)

    @property
    def base_score(self) -> float:
        """``S_base``: highest base score among *rated* advisories (5.5 if none are rated)."""
        rated = [v.base_score for v in self.vulnerabilities if v.severity != "UNKNOWN"]
        return max(rated) if rated else BAND_MIDPOINT["UNKNOWN"]

    @property
    def cves(self) -> list[str]:
        return sorted({c for v in self.vulnerabilities for c in v.cves})

    def to_dict(self) -> dict[str, Any]:
        return {
            "package": self.package,
            "version": self.version,
            "source": self.source,
            "source_version": self.source_version,
            "resolution": self.resolution,
            "max_severity": self.max_severity,
            "base_score": self.base_score,
            "cves": self.cves,
            "vulnerabilities": [v.to_dict() for v in self.vulnerabilities],
        }


@dataclass
class OSPatchStatus:
    """Patch level of the operating system itself (Windows and macOS scans).

    ``installed`` and ``latest`` are build or version strings; ``missing_updates``
    names the updates that would fix the reported CVEs, newest first.
    """

    vendor: str
    product: str
    installed: str
    latest: str | None = None
    latest_update: str | None = None
    latest_release: str | None = None
    missing_updates: list[str] = field(default_factory=list)
    checked_releases: list[str] = field(default_factory=list)
    supported: bool | None = None
    undetermined: int = 0
    data_sources: list[str] = field(default_factory=list)
    #: The comparison with the vendor's releases finished, from live or cached data.
    #: False when the data was unavailable: then "up to date" cannot be claimed.
    determined: bool = False

    @property
    def up_to_date(self) -> bool:
        return not self.missing_updates

    def to_dict(self) -> dict[str, Any]:
        return {
            "vendor": self.vendor,
            "product": self.product,
            "installed": self.installed,
            "latest": self.latest,
            "latest_update": self.latest_update,
            "latest_release": self.latest_release,
            "determined": self.determined,
            "up_to_date": self.up_to_date,
            "missing_updates": list(self.missing_updates),
            "checked_releases": list(self.checked_releases),
            "supported": self.supported,
            "undetermined": self.undetermined,
            "data_sources": list(self.data_sources),
        }


@dataclass
class CVEScanResult:
    ecosystem: str | None
    ecosystems: list[str] = field(default_factory=list)
    packages_scanned: int = 0
    findings: list[PackageFinding] = field(default_factory=list)
    cache_hits: int = 0
    cache_misses: int = 0
    uncached: int = 0
    offline: bool = False
    errors: list[str] = field(default_factory=list)
    resolution_counts: dict[str, int] = field(default_factory=dict)
    #: ``osv`` (Linux packages), ``msrc`` (Windows) or ``apple`` (macOS).
    source: str = "osv"
    os_patch: OSPatchStatus | None = None
    #: Informational messages (``errors`` mark an incomplete scan; notes do not).
    notes: list[str] = field(default_factory=list)

    @property
    def exploited_cves(self) -> list[str]:
        """CVE identifiers known to be exploited in the wild, across all findings."""
        return sorted(
            {c for f in self.findings for v in f.vulnerabilities if v.exploited for c in v.cves}
        )

    @property
    def vulnerability_count(self) -> int:
        """Advisory/package pairs (each advisory counted once per binary package)."""
        return sum(len(f.vulnerabilities) for f in self.findings)

    @property
    def unique_cves(self) -> int:
        """Distinct CVE identifiers across the host."""
        return len({c for f in self.findings for c in f.cves})

    def severity_counts(self) -> dict[str, int]:
        counts = dict.fromkeys(SEVERITY_ORDER, 0)
        for finding in self.findings:
            for vuln in finding.vulnerabilities:
                counts[vuln.severity] += 1
        return counts

    def to_dict(self) -> dict[str, Any]:
        return {
            "ecosystem": self.ecosystem,
            "ecosystems": list(self.ecosystems),
            "packages_scanned": self.packages_scanned,
            "resolution_counts": dict(self.resolution_counts),
            "vulnerable_packages": len(self.findings),
            "vulnerability_count": self.vulnerability_count,
            "unique_cves": self.unique_cves,
            "severity_counts": self.severity_counts(),
            "cache_hits": self.cache_hits,
            "cache_misses": self.cache_misses,
            "uncached": self.uncached,
            "offline": self.offline,
            "errors": list(self.errors),
            "notes": list(self.notes),
            "source": self.source,
            "exploited_cves": self.exploited_cves,
            "os_patch": self.os_patch.to_dict() if self.os_patch else None,
            "findings": [f.to_dict() for f in self.findings],
        }


# --------------------------------------------------------------------------------------
# OS detection & package inventory
# --------------------------------------------------------------------------------------


def parse_os_release(path: Path = Path("/etc/os-release")) -> dict[str, str]:
    """Parse an os-release file; falls back to /usr/lib/os-release; ``{}`` if absent."""
    candidates = [path]
    if path == Path("/etc/os-release"):
        candidates.append(Path("/usr/lib/os-release"))
    for candidate in candidates:
        try:
            text = candidate.read_text(encoding="utf-8")
        except OSError:
            continue
        data: dict[str, str] = {}
        for line in text.splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, _, value = line.partition("=")
            value = value.strip()
            if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
                value = value[1:-1]
            data[key.strip()] = value
        return data
    return {}


def detect_ecosystem(os_release: dict[str, str]) -> str | None:
    """Primary OSV ecosystem for an os-release mapping (see :mod:`platforms`).

    ``Ubuntu:22.04:LTS``, ``Debian:12``, ``Rocky Linux:9``, ``Alpine:v3.21``, ...;
    ``None`` when OSV publishes no data for the distribution.
    """
    ecosystems = detect_ecosystems(os_release)
    return ecosystems[0] if ecosystems else None


def parse_dpkg_output(text: str) -> list[InstalledPackage]:
    """Parse tab-separated ``dpkg-query`` output into installed packages.

    The status column is located by content, so the v0.2 layout
    (``Package Version source:Package source:Version Status``), the v0.1 layout
    (``Package Version Status source:Package source:Version``) and the plain
    3-column layout (``Package Version Status``) are all accepted. Rows whose
    status is ``install ok installed`` or ``hold ok installed`` are kept (held
    packages are installed and are the likeliest to miss security updates).
    """
    packages: dict[str, InstalledPackage] = {}
    for line in text.splitlines():
        cols = [c.strip() for c in line.split("\t")]
        if len(cols) < 3:
            continue
        status_idx = next((i for i, c in enumerate(cols) if _DPKG_STATUS_RE.match(c)), None)
        if status_idx is None or status_idx < 2:
            continue
        want, error_flag, state = cols[status_idx].split()
        if want not in _INSTALLED_WANTS or error_flag != "ok" or state != "installed":
            continue
        name, version = cols[0], cols[1]
        if not name or not version:
            continue
        extra = [c for i, c in enumerate(cols) if i >= 2 and i != status_idx]
        source = extra[0] if extra else ""
        source_version = extra[1] if len(extra) > 1 else ""
        packages[name] = InstalledPackage(name, version, source, source_version)
    return [packages[k] for k in sorted(packages)]


def _rpm_evr(epoch: str, version: str, release: str) -> str:
    """``[epoch:]version-release`` exactly as OSV's RPM ecosystems spell versions."""
    evr = f"{version}-{release}" if release and release != "(none)" else version
    return f"{epoch}:{evr}" if epoch.isdigit() and int(epoch) > 0 else evr


def source_rpm_name(sourcerpm: str) -> str:
    """``openssl-3.0.7-25.el9_3.src.rpm`` -> ``openssl``; ``""`` if not a source RPM name."""
    for suffix in (".src.rpm", ".nosrc.rpm"):
        if sourcerpm.endswith(suffix):
            parts = sourcerpm[: -len(suffix)].rsplit("-", 2)
            return parts[0] if len(parts) == 3 else ""
    return ""


def parse_rpm_output(text: str) -> list[InstalledPackage]:
    """Parse ``rpm -qa --qf RPM_QUERYFORMAT`` output.

    Versions keep a non-zero epoch (``1:3.0.7-25.el9``): without it every package
    with an epoch would compare as older than its fixes. Distinct installed
    versions of one name (e.g. several kernels) are all kept.
    """
    packages: dict[tuple[str, str], InstalledPackage] = {}
    for line in text.splitlines():
        cols = [c.strip() for c in line.split("\t")]
        if len(cols) < 6:
            continue
        name, epoch, version, release, _arch, sourcerpm = cols[:6]
        if not name or not version or name == "gpg-pubkey":
            continue
        evr = _rpm_evr(epoch, version, release)
        source = source_rpm_name(sourcerpm)
        packages[(name, evr)] = InstalledPackage(name, evr, source, evr if source else "")
    return [packages[k] for k in sorted(packages)]


def parse_apk_installed(text: str) -> list[InstalledPackage]:
    """Parse Alpine's ``/lib/apk/db/installed`` (``P:`` name, ``V:`` version, ``o:`` origin)."""
    packages: dict[tuple[str, str], InstalledPackage] = {}
    for block in re.split(r"\n\s*\n", text):
        fields: dict[str, str] = {}
        for line in block.splitlines():
            if len(line) > 2 and line[1] == ":":
                fields.setdefault(line[0], line[2:].strip())
        name, version = fields.get("P", ""), fields.get("V", "")
        if not name or not version:
            continue
        origin = fields.get("o", "")
        packages[(name, version)] = InstalledPackage(
            name, version, origin, version if origin else ""
        )
    return [packages[k] for k in sorted(packages)]


def list_installed_packages(
    runner: CommandRunner = run_command,
    manager: str = "dpkg",
    apk_db: Path = APK_INSTALLED_DB,
) -> list[InstalledPackage] | None:
    """Installed packages from ``dpkg``, ``rpm`` or ``apk``; ``None`` if unavailable."""
    if manager == "dpkg":
        result = runner(["dpkg-query", "-W", "-f=" + DPKG_FORMAT])
        return parse_dpkg_output(result.stdout) if result is not None and result.ok else None
    if manager == "rpm":
        result = runner(["rpm", "-qa", "--qf", RPM_QUERYFORMAT])
        return parse_rpm_output(result.stdout) if result is not None and result.ok else None
    if manager == "apk":
        try:
            return parse_apk_installed(apk_db.read_text(encoding="utf-8", errors="replace"))
        except OSError:
            return None
    return None


# --------------------------------------------------------------------------------------
# Severity normalisation
# --------------------------------------------------------------------------------------

_CVSS3_WEIGHTS: dict[str, dict[str, float]] = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "C": {"H": 0.56, "L": 0.22, "N": 0.0},
    "I": {"H": 0.56, "L": 0.22, "N": 0.0},
    "A": {"H": 0.56, "L": 0.22, "N": 0.0},
}


def _roundup(value: float) -> float:
    int_input = round(value * 100000)
    if int_input % 10000 == 0:
        return int_input / 100000.0
    return (math.floor(int_input / 10000) + 1) / 10.0


def cvss3_base_score(vector: str) -> float | None:
    """Compute a CVSS v3.0/3.1 base score from its vector string."""
    if not vector.startswith("CVSS:3"):
        return None
    metrics = dict(part.split(":", 1) for part in vector.split("/")[1:] if ":" in part)
    try:
        scope_changed = metrics["S"] == "C"
        pr = {"N": 0.85, "L": 0.68 if scope_changed else 0.62, "H": 0.5 if scope_changed else 0.27}[
            metrics["PR"]
        ]
        av = _CVSS3_WEIGHTS["AV"][metrics["AV"]]
        ac = _CVSS3_WEIGHTS["AC"][metrics["AC"]]
        ui = _CVSS3_WEIGHTS["UI"][metrics["UI"]]
        c = _CVSS3_WEIGHTS["C"][metrics["C"]]
        i = _CVSS3_WEIGHTS["I"][metrics["I"]]
        a = _CVSS3_WEIGHTS["A"][metrics["A"]]
    except KeyError:
        return None
    iss = 1 - (1 - c) * (1 - i) * (1 - a)
    impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if scope_changed else 6.42 * iss
    exploitability = 8.22 * av * ac * pr * ui
    if impact <= 0:
        return 0.0
    if scope_changed:
        return _roundup(min(1.08 * (impact + exploitability), 10.0))
    return _roundup(min(impact + exploitability, 10.0))


def score_to_severity(score: float) -> str:
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    if score > 0.0:
        return "LOW"
    return "UNKNOWN"


_LABELS: dict[str, str] = {
    "critical": "CRITICAL",
    "high": "HIGH",
    "important": "HIGH",
    "medium": "MEDIUM",
    "moderate": "MEDIUM",
    "low": "LOW",
    "negligible": "LOW",
    "unimportant": "LOW",
}


def normalize_label(label: str) -> str | None:
    cleaned = label.strip().lower().rstrip("*").strip()
    return _LABELS.get(cleaned)


def _best_cvss3(record: dict[str, Any]) -> float | None:
    best: float | None = None
    for entry in record.get("severity") or []:
        if str(entry.get("type", "")).upper().startswith("CVSS_V3"):
            score = cvss3_base_score(str(entry.get("score", "")))
            if score is not None and score > 0 and (best is None or score > best):
                best = score
    return best


def extract_severity_details(record: dict[str, Any]) -> tuple[str, str, float | None]:
    """Return ``(label, source, best_cvss3)`` using a fixed precedence.

    distro rating (Ubuntu priority / Debian urgency) > CVSS v3 > database_specific.
    """
    cvss = _best_cvss3(record)
    for entry in record.get("severity") or []:
        if str(entry.get("type", "")).lower() == "ubuntu":
            label = normalize_label(str(entry.get("score", "")))
            if label:
                return label, "distro", cvss
    for affected in record.get("affected") or []:
        for block in ("ecosystem_specific", "database_specific"):
            specific = affected.get(block) or {}
            for key in ("urgency", "severity"):
                if isinstance(specific.get(key), str):
                    label = normalize_label(specific[key])
                    if label:
                        return label, "distro", cvss
    if cvss is not None:
        return score_to_severity(cvss), "cvss", cvss
    db_specific = record.get("database_specific") or {}
    if isinstance(db_specific.get("severity"), str):
        label = normalize_label(db_specific["severity"])
        if label:
            return label, "database", cvss
    return "UNKNOWN", "none", cvss


def extract_severity(record: dict[str, Any]) -> str:
    """Deterministic severity label: distro rating > CVSS v3 > database_specific."""
    return extract_severity_details(record)[0]


def normalize_vulnerability(record: dict[str, Any]) -> Vulnerability:
    vuln_id = str(record.get("id", ""))
    haystack = [vuln_id, *(record.get("aliases") or []), *(record.get("upstream") or [])]
    cves = sorted({m for item in haystack for m in _CVE_RE.findall(str(item))})
    summary = str(record.get("summary") or "").strip()
    if not summary:
        details = str(record.get("details") or "").strip()
        summary = details.splitlines()[0] if details else ""
    label, source, cvss = extract_severity_details(record)
    return Vulnerability(
        id=vuln_id,
        severity=label,
        cves=tuple(cves),
        summary=summary[:200],
        modified=str(record.get("modified", "")),
        severity_source=source,
        score=cvss if source == "cvss" else None,
        cvss_score=cvss,
    )


def trim_record(record: dict[str, Any]) -> dict[str, Any]:
    """Keep only the OSV fields normalisation reads (drops bulky version ranges).

    Storing trimmed *raw* records means future normalisation changes never
    require refetching from OSV.
    """
    out: dict[str, Any] = {
        k: record[k]
        for k in ("id", "modified", "summary", "aliases", "upstream", "related", "severity")
        if k in record
    }
    if record.get("details"):
        out["details"] = str(record["details"])[:500]
    top = record.get("database_specific") or {}
    if isinstance(top.get("severity"), str):
        out["database_specific"] = {"severity": top["severity"]}
    affected: list[dict[str, Any]] = []
    for entry in record.get("affected") or []:
        slim: dict[str, Any] = {}
        for block in ("ecosystem_specific", "database_specific"):
            spec = entry.get(block) or {}
            kept = {k: spec[k] for k in ("urgency", "severity") if isinstance(spec.get(k), str)}
            if kept:
                slim[block] = kept
        if slim:
            affected.append(slim)
    if affected:
        out["affected"] = affected
    return out


# --------------------------------------------------------------------------------------
# SQLite cache
# --------------------------------------------------------------------------------------


def default_cache_path(platform: str | None = None) -> Path:
    """Per-OS cache location (``DEB_SEC_AUDIT_CACHE_DB`` overrides everywhere).

    Linux ``$XDG_CACHE_HOME`` or ``~/.cache``; macOS ``~/Library/Caches``;
    Windows ``%LOCALAPPDATA%``.
    """
    override = os.environ.get("DEB_SEC_AUDIT_CACHE_DB")
    if override:
        return Path(override)
    system = platform or sys.platform
    if system == "win32":
        local = os.environ.get("LOCALAPPDATA")
        root = Path(local) if local else Path.home() / "AppData" / "Local"
        return root / "deb-sec-audit" / "Cache" / "osv.db"
    if system == "darwin":
        return Path.home() / "Library" / "Caches" / "deb-sec-audit" / "osv.db"
    base = os.environ.get("XDG_CACHE_HOME")
    root = Path(base) if base else Path.home() / ".cache"
    return root / "deb-sec-audit" / "osv.db"


class LocalOSVCache:
    """SQLite cache of per-package advisory ID lists, trimmed OSV records and feeds.

    Schema v2 stores raw (trimmed) records and normalises them on read; the v0.1
    ``vuln_cache`` table of pre-normalised payloads is dropped on open, and its
    records are refetched by the next online scan. Schema v3 adds ``feed_cache``:
    trimmed JSON from the Windows and macOS advisory sources (Microsoft Security
    Update Guide, SOFA, CISA KEV, CVE records), keyed by feed and key.
    """

    def __init__(
        self,
        path: Path | None = None,
        ttl_seconds: int = CACHE_TTL_SECONDS,
        clock: Clock = time.time,
    ) -> None:
        self.path = path or default_cache_path()
        self.ttl_seconds = ttl_seconds
        self.clock = clock
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(self.path), check_same_thread=False)
        self._conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS package_cache (
                ecosystem  TEXT NOT NULL,
                package    TEXT NOT NULL,
                version    TEXT NOT NULL,
                vuln_ids   TEXT NOT NULL,
                fetched_at REAL NOT NULL,
                PRIMARY KEY (ecosystem, package, version)
            );
            CREATE TABLE IF NOT EXISTS vuln_records (
                id         TEXT PRIMARY KEY,
                modified   TEXT NOT NULL,
                record     TEXT NOT NULL,
                fetched_at REAL NOT NULL
            );
            CREATE TABLE IF NOT EXISTS feed_cache (
                feed       TEXT NOT NULL,
                key        TEXT NOT NULL,
                payload    TEXT NOT NULL,
                fetched_at REAL NOT NULL,
                PRIMARY KEY (feed, key)
            );
            CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
            DROP TABLE IF EXISTS vuln_cache;
            """
        )
        self._conn.executemany(
            "INSERT OR REPLACE INTO meta(key, value) VALUES (?, ?)",
            [("tool_version", __version__), ("schema_version", str(CACHE_SCHEMA_VERSION))],
        )
        self._conn.commit()

    # -- lifecycle ------------------------------------------------------------------
    def close(self) -> None:
        self._conn.close()

    def __enter__(self) -> LocalOSVCache:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    # -- package entries ------------------------------------------------------------
    def _fresh(self, fetched_at: float) -> bool:
        return (self.clock() - fetched_at) < self.ttl_seconds

    def get_package(
        self, ecosystem: str, package: str, version: str, *, allow_stale: bool = False
    ) -> list[str] | None:
        row = self._conn.execute(
            "SELECT vuln_ids, fetched_at FROM package_cache "
            "WHERE ecosystem=? AND package=? AND version=?",
            (ecosystem, package, version),
        ).fetchone()
        if row is None or (not allow_stale and not self._fresh(row[1])):
            return None
        return list(json.loads(row[0]))

    def load_ecosystem(
        self, ecosystem: str, *, allow_stale: bool = False
    ) -> dict[tuple[str, str], list[str]]:
        """Bulk-load all entries for an ecosystem (fast path for large inventories)."""
        out: dict[tuple[str, str], list[str]] = {}
        for package, version, vuln_ids, fetched_at in self._conn.execute(
            "SELECT package, version, vuln_ids, fetched_at FROM package_cache WHERE ecosystem=?",
            (ecosystem,),
        ):
            if allow_stale or self._fresh(fetched_at):
                out[(package, version)] = list(json.loads(vuln_ids))
        return out

    def put_packages(self, ecosystem: str, entries: Iterable[tuple[str, str, list[str]]]) -> None:
        now = self.clock()
        self._conn.executemany(
            "INSERT OR REPLACE INTO package_cache(ecosystem, package, version, vuln_ids, "
            "fetched_at) VALUES (?, ?, ?, ?, ?)",
            [(ecosystem, p, v, json.dumps(sorted(ids)), now) for p, v, ids in entries],
        )
        self._conn.commit()

    def put_package(self, ecosystem: str, package: str, version: str, ids: list[str]) -> None:
        self.put_packages(ecosystem, [(package, version, ids)])

    # -- vulnerability records ------------------------------------------------------
    def get_vulns(self, ids: Iterable[str]) -> dict[str, Vulnerability]:
        """Normalised advisories for the cached subset of ``ids``."""
        wanted = sorted(set(ids))
        out: dict[str, Vulnerability] = {}
        for start in range(0, len(wanted), 500):
            chunk = wanted[start : start + 500]
            placeholders = ",".join("?" * len(chunk))
            for vid, record in self._conn.execute(
                f"SELECT id, record FROM vuln_records WHERE id IN ({placeholders})", chunk
            ):
                out[vid] = normalize_vulnerability(json.loads(record))
        return out

    def put_records(self, records: Iterable[dict[str, Any]]) -> None:
        """Store raw OSV records (trimmed to the fields normalisation reads)."""
        now = self.clock()
        rows = []
        for record in records:
            if not record.get("id"):
                continue
            slim = trim_record(record)
            rows.append(
                (
                    str(slim["id"]),
                    str(slim.get("modified", "")),
                    json.dumps(slim, sort_keys=True),
                    now,
                )
            )
        self._conn.executemany(
            "INSERT OR REPLACE INTO vuln_records(id, modified, record, fetched_at) "
            "VALUES (?, ?, ?, ?)",
            rows,
        )
        self._conn.commit()

    # -- advisory feeds (Windows / macOS) -------------------------------------------
    def get_feeds(self, feed: str, keys: Iterable[str]) -> dict[str, tuple[Any, float]]:
        """``{key: (payload, fetched_at)}`` for the cached subset of ``keys``.

        Freshness is the caller's decision: feeds differ (a Microsoft release month
        is keyed by its revision date, CVE records age out after a week).
        """
        wanted = sorted(set(keys))
        out: dict[str, tuple[Any, float]] = {}
        for start in range(0, len(wanted), 500):
            chunk = wanted[start : start + 500]
            placeholders = ",".join("?" * len(chunk))
            for key, payload, fetched_at in self._conn.execute(
                f"SELECT key, payload, fetched_at FROM feed_cache "
                f"WHERE feed=? AND key IN ({placeholders})",
                (feed, *chunk),
            ):
                out[key] = (json.loads(payload), fetched_at)
        return out

    def get_feed(self, feed: str, key: str) -> tuple[Any, float] | None:
        return self.get_feeds(feed, [key]).get(key)

    def put_feeds(self, feed: str, items: Iterable[tuple[str, Any]]) -> None:
        now = self.clock()
        self._conn.executemany(
            "INSERT OR REPLACE INTO feed_cache(feed, key, payload, fetched_at) VALUES (?, ?, ?, ?)",
            [(feed, key, json.dumps(payload, sort_keys=True), now) for key, payload in items],
        )
        self._conn.commit()

    def put_feed(self, feed: str, key: str, payload: Any) -> None:
        self.put_feeds(feed, [(key, payload)])

    def fresh(self, fetched_at: float, max_age: float | None = None) -> bool:
        """True when an entry fetched at ``fetched_at`` is younger than ``max_age``
        (default: the cache TTL)."""
        limit = self.ttl_seconds if max_age is None else max_age
        return (self.clock() - fetched_at) < limit

    # -- maintenance ----------------------------------------------------------------
    def stats(self) -> dict[str, Any]:
        now = self.clock()
        cutoff = now - self.ttl_seconds
        pkg_total = self._conn.execute("SELECT COUNT(*) FROM package_cache").fetchone()[0]
        pkg_fresh = self._conn.execute(
            "SELECT COUNT(*) FROM package_cache WHERE fetched_at > ?", (cutoff,)
        ).fetchone()[0]
        vuln_total = self._conn.execute("SELECT COUNT(*) FROM vuln_records").fetchone()[0]
        ecosystems = [
            {"ecosystem": eco, "packages": count}
            for eco, count in self._conn.execute(
                "SELECT ecosystem, COUNT(*) FROM package_cache "
                "GROUP BY ecosystem ORDER BY ecosystem"
            )
        ]
        feeds = [
            {"feed": feed, "entries": count}
            for feed, count in self._conn.execute(
                "SELECT feed, COUNT(*) FROM feed_cache GROUP BY feed ORDER BY feed"
            )
        ]
        oldest, newest = self._conn.execute(
            "SELECT MIN(fetched_at), MAX(fetched_at) FROM package_cache"
        ).fetchone()
        try:
            size = self.path.stat().st_size
        except OSError:
            size = 0
        return {
            "path": str(self.path),
            "schema_version": CACHE_SCHEMA_VERSION,
            "size_bytes": size,
            "ttl_seconds": self.ttl_seconds,
            "package_entries": pkg_total,
            "package_entries_fresh": pkg_fresh,
            "package_entries_stale": pkg_total - pkg_fresh,
            "vulnerability_records": vuln_total,
            "ecosystems": ecosystems,
            "feeds": feeds,
            "oldest_entry_age_seconds": None if oldest is None else round(now - oldest),
            "newest_entry_age_seconds": None if newest is None else round(now - newest),
        }

    def clear(self) -> int:
        removed = 0
        for table in ("package_cache", "vuln_records", "feed_cache"):
            removed += self._conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
            self._conn.execute(f"DELETE FROM {table}")
        self._conn.commit()
        self._conn.execute("VACUUM")
        return int(removed)


# --------------------------------------------------------------------------------------
# OSV client
# --------------------------------------------------------------------------------------


class OSVClient:
    """Minimal synchronous OSV.dev API client."""

    def __init__(
        self,
        base_url: str = OSV_API,
        *,
        timeout: float = 30.0,
        transport: httpx.BaseTransport | None = None,
        max_workers: int = 8,
    ) -> None:
        self._client = httpx.Client(
            base_url=base_url,
            timeout=timeout,
            transport=transport,
            verify=tls_context(),
            headers={"User-Agent": f"deb-sec-audit/{__version__}"},
        )
        self.max_workers = max_workers

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> OSVClient:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def query_batch(self, queries: Sequence[dict[str, Any]]) -> list[list[dict[str, str]]]:
        """POST ``/querybatch`` in chunks of :data:`BATCH_SIZE`, following page tokens."""
        results: list[list[dict[str, str]]] = []
        for start in range(0, len(queries), BATCH_SIZE):
            chunk = list(queries[start : start + BATCH_SIZE])
            response = self._client.post("/querybatch", json={"queries": chunk})
            response.raise_for_status()
            chunk_results = response.json().get("results", [])
            if len(chunk_results) != len(chunk):
                raise ValueError("OSV querybatch returned a mismatched result count")
            for query, result in zip(chunk, chunk_results, strict=True):
                vulns = list(result.get("vulns") or [])
                token = result.get("next_page_token")
                pages = 0
                while token and pages < 20:
                    page = self._client.post(
                        "/querybatch", json={"queries": [{**query, "page_token": token}]}
                    )
                    page.raise_for_status()
                    page_result = (page.json().get("results") or [{}])[0]
                    vulns.extend(page_result.get("vulns") or [])
                    token = page_result.get("next_page_token")
                    pages += 1
                results.append(vulns)
        return results

    def get_vuln(self, vuln_id: str) -> dict[str, Any]:
        response = self._client.get(f"/vulns/{vuln_id}")
        response.raise_for_status()
        return dict(response.json())

    def get_vulns(self, ids: Sequence[str]) -> tuple[list[dict[str, Any]], list[str]]:
        """Fetch several records concurrently; returns (records, error messages)."""
        records: list[dict[str, Any]] = []
        errors: list[str] = []

        def fetch(vid: str) -> dict[str, Any] | str:
            try:
                return self.get_vuln(vid)
            except (httpx.HTTPError, ValueError) as exc:
                return f"{vid}: {exc}"

        with ThreadPoolExecutor(max_workers=self.max_workers) as pool:
            for outcome in pool.map(fetch, sorted(ids)):
                if isinstance(outcome, str):
                    errors.append(outcome)
                else:
                    records.append(outcome)
        return records, errors


# --------------------------------------------------------------------------------------
# Scanner
# --------------------------------------------------------------------------------------


def scan_packages(
    packages: Sequence[InstalledPackage],
    ecosystems: str | Sequence[str],
    cache: LocalOSVCache,
    *,
    client: OSVClient | None = None,
    offline: bool = False,
) -> CVEScanResult:
    """Resolve advisories for ``packages`` using the cache first, then OSV for misses.

    Each unique ``(osv_name, osv_version)`` pair is queried once per ecosystem and the
    advisory IDs are unioned across ecosystems; they are attached to every binary
    package built from that source. In ``offline`` mode no network client is used,
    stale cache entries are accepted and never-cached sources are counted in
    ``uncached``.
    """
    ecos = [ecosystems] if isinstance(ecosystems, str) else list(dict.fromkeys(ecosystems))
    unique = {(p.name, p.version): p for p in packages}  # one entry per installed package
    pkgs = [unique[key] for key in sorted(unique)]
    result = CVEScanResult(
        ecosystem=ecos[0] if ecos else None,
        ecosystems=ecos,
        packages_scanned=len(pkgs),
        offline=offline,
    )
    result.resolution_counts = {
        "source": sum(1 for p in pkgs if p.resolution == "source"),
        "binary": sum(1 for p in pkgs if p.resolution == "binary"),
    }
    keys = sorted({(p.osv_name, p.osv_version) for p in pkgs})

    resolved: dict[tuple[str, str], set[str]] = {key: set() for key in keys}
    misses: list[tuple[str, str, str]] = []  # (ecosystem, name, version)
    for eco in ecos:
        cached = cache.load_ecosystem(eco, allow_stale=offline)
        for key in keys:
            if key in cached:
                resolved[key].update(cached[key])
                result.cache_hits += 1
            else:
                misses.append((eco, *key))
    result.cache_misses = len(misses)

    known_vulns: dict[str, Vulnerability] = {}
    if offline:
        result.uncached = len({(name, version) for _, name, version in misses})
        all_ids = {vid for ids in resolved.values() for vid in ids}
        known_vulns.update(cache.get_vulns(all_ids))
    else:
        own_client = client is None
        client = client or OSVClient()
        try:
            if misses:
                _fetch_misses(misses, cache, client, resolved, known_vulns, result)
            all_ids = {vid for ids in resolved.values() for vid in ids}
            known_vulns.update(cache.get_vulns(all_ids - known_vulns.keys()))
            # Backfill advisory details that a previous run failed to fetch.
            backfill = sorted(all_ids - known_vulns.keys())
            if backfill:
                records, errors = client.get_vulns(backfill)
                cache.put_records(records)
                known_vulns.update({str(r.get("id")): normalize_vulnerability(r) for r in records})
                if errors:
                    result.errors.append(f"{len(errors)} advisory detail lookups failed")
        finally:
            if own_client:
                client.close()

    by_key: dict[tuple[str, str], tuple[Vulnerability, ...]] = {}
    for key, ids in resolved.items():
        if ids:
            vulns = [known_vulns.get(vid) or Vulnerability(id=vid) for vid in sorted(set(ids))]
            by_key[key] = tuple(
                sorted(
                    inherit_notice_severity(vulns),
                    key=lambda v: (-SEVERITY_ORDER[v.severity], -v.base_score, v.id),
                )
            )

    for pkg in pkgs:
        vulns = by_key.get((pkg.osv_name, pkg.osv_version))
        if vulns:
            result.findings.append(
                PackageFinding(
                    pkg.name, pkg.version, pkg.osv_name, pkg.osv_version, vulns, pkg.resolution
                )
            )
    result.findings.sort(
        key=lambda f: (-SEVERITY_ORDER[f.max_severity], -f.base_score, f.package, f.version)
    )
    return result


def inherit_notice_severity(vulns: Sequence[Vulnerability]) -> list[Vulnerability]:
    """Give severity-less notices (e.g. ``USN-*``, ``DSA-*``) the severity and score
    of the highest-rated sibling advisory for the same package sharing a CVE ID."""
    best_for_cve: dict[str, Vulnerability] = {}
    for v in vulns:
        if v.severity == "UNKNOWN":
            continue
        for cve in v.cves:
            current = best_for_cve.get(cve)
            if current is None or (SEVERITY_ORDER[v.severity], v.base_score) > (
                SEVERITY_ORDER[current.severity],
                current.base_score,
            ):
                best_for_cve[cve] = v
    out: list[Vulnerability] = []
    for v in vulns:
        siblings = [best_for_cve[c] for c in v.cves if c in best_for_cve]
        if v.severity == "UNKNOWN" and siblings:
            best = max(siblings, key=lambda s: (SEVERITY_ORDER[s.severity], s.base_score, s.id))
            v = Vulnerability(
                id=v.id,
                severity=best.severity,
                cves=v.cves,
                summary=v.summary,
                modified=v.modified,
                severity_source="inherited",
                score=best.score,
                cvss_score=v.cvss_score,
            )
        out.append(v)
    return out


def _fetch_misses(
    misses: list[tuple[str, str, str]],
    cache: LocalOSVCache,
    client: OSVClient,
    resolved: dict[tuple[str, str], set[str]],
    known_vulns: dict[str, Vulnerability],
    result: CVEScanResult,
) -> None:
    queries = [
        {"package": {"name": name, "ecosystem": ecosystem}, "version": version}
        for ecosystem, name, version in misses
    ]
    try:
        batch = client.query_batch(queries)
    except (httpx.HTTPError, ValueError) as exc:
        result.errors.append(f"OSV querybatch failed: {exc}")
        result.uncached = len({(name, version) for _, name, version in misses})
        return

    stubs: dict[str, str] = {}
    entries: dict[str, list[tuple[str, str, list[str]]]] = {}
    for (ecosystem, name, version), vulns in zip(misses, batch, strict=True):
        ids = sorted({str(v["id"]) for v in vulns if v.get("id")})
        for v in vulns:
            if v.get("id"):
                stubs[str(v["id"])] = str(v.get("modified", ""))
        resolved[(name, version)].update(ids)
        entries.setdefault(ecosystem, []).append((name, version, ids))

    cached_vulns = cache.get_vulns(stubs)
    to_fetch = [
        vid
        for vid, modified in stubs.items()
        if vid not in cached_vulns or (modified and cached_vulns[vid].modified != modified)
    ]
    known_vulns.update({k: v for k, v in cached_vulns.items() if k not in to_fetch})
    if to_fetch:
        records, errors = client.get_vulns(to_fetch)
        cache.put_records(records)
        known_vulns.update({str(r.get("id")): normalize_vulnerability(r) for r in records})
        if errors:
            result.errors.append(f"{len(errors)} advisory detail lookups failed")
    for ecosystem, rows in entries.items():
        cache.put_packages(ecosystem, rows)
