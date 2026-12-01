"""Distro-aware CVE scanner backed by the OSV.dev API and a local SQLite cache.

Packages are queried by their **source** package name and version, because the
Debian and Ubuntu OSV ecosystems publish advisories against source packages.
"""

from __future__ import annotations

import json
import math
import os
import re
import sqlite3
import time
from collections.abc import Callable, Iterable, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

import httpx

from deb_sec_audit import __version__
from deb_sec_audit._utils import CommandRunner, run_command

OSV_API = "https://api.osv.dev/v1"
BATCH_SIZE = 100
CACHE_TTL_SECONDS = 24 * 60 * 60
DPKG_FORMAT = "${Package}\\t${Version}\\t${Status}\\t${source:Package}\\t${source:Version}\\n"

SEVERITY_ORDER: dict[str, int] = {"UNKNOWN": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}")

Clock = Callable[[], float]

# --------------------------------------------------------------------------------------
# Data model
# --------------------------------------------------------------------------------------


@dataclass(frozen=True)
class InstalledPackage:
    name: str
    version: str
    source: str
    source_version: str


@dataclass(frozen=True)
class Vulnerability:
    id: str
    severity: str = "UNKNOWN"
    cves: tuple[str, ...] = ()
    summary: str = ""
    modified: str = ""

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["cves"] = list(self.cves)
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Vulnerability:
        return cls(
            id=str(data["id"]),
            severity=str(data.get("severity", "UNKNOWN")),
            cves=tuple(data.get("cves", ())),
            summary=str(data.get("summary", "")),
            modified=str(data.get("modified", "")),
        )


@dataclass(frozen=True)
class PackageFinding:
    package: str
    version: str
    source: str
    source_version: str
    vulnerabilities: tuple[Vulnerability, ...]

    @property
    def max_severity(self) -> str:
        if not self.vulnerabilities:
            return "UNKNOWN"
        return max((v.severity for v in self.vulnerabilities), key=SEVERITY_ORDER.__getitem__)

    @property
    def cves(self) -> list[str]:
        return sorted({c for v in self.vulnerabilities for c in v.cves})

    def to_dict(self) -> dict[str, Any]:
        return {
            "package": self.package,
            "version": self.version,
            "source": self.source,
            "source_version": self.source_version,
            "max_severity": self.max_severity,
            "cves": self.cves,
            "vulnerabilities": [v.to_dict() for v in self.vulnerabilities],
        }


@dataclass
class CVEScanResult:
    ecosystem: str | None
    packages_scanned: int = 0
    findings: list[PackageFinding] = field(default_factory=list)
    cache_hits: int = 0
    cache_misses: int = 0
    uncached: int = 0
    offline: bool = False
    errors: list[str] = field(default_factory=list)

    @property
    def vulnerability_count(self) -> int:
        return sum(len(f.vulnerabilities) for f in self.findings)

    def severity_counts(self) -> dict[str, int]:
        counts = dict.fromkeys(SEVERITY_ORDER, 0)
        for finding in self.findings:
            for vuln in finding.vulnerabilities:
                counts[vuln.severity] += 1
        return counts

    def to_dict(self) -> dict[str, Any]:
        return {
            "ecosystem": self.ecosystem,
            "packages_scanned": self.packages_scanned,
            "vulnerable_packages": len(self.findings),
            "vulnerability_count": self.vulnerability_count,
            "severity_counts": self.severity_counts(),
            "cache_hits": self.cache_hits,
            "cache_misses": self.cache_misses,
            "uncached": self.uncached,
            "offline": self.offline,
            "errors": list(self.errors),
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
    """Map os-release fields to an OSV ecosystem string.

    ``Ubuntu:22.04:LTS``, ``Ubuntu:24.10``, ``Debian:12``; ``None`` if unsupported.
    """
    distro = os_release.get("ID", "").lower()
    version_id = os_release.get("VERSION_ID", "")
    if distro == "ubuntu" and re.fullmatch(r"\d{2}\.\d{2}", version_id):
        is_lts = "LTS" in os_release.get("VERSION", "") or (
            version_id.endswith(".04") and int(version_id[:2]) % 2 == 0
        )
        return f"Ubuntu:{version_id}:LTS" if is_lts else f"Ubuntu:{version_id}"
    if distro == "debian":
        major = version_id.split(".", 1)[0]
        if major.isdigit():
            return f"Debian:{major}"
    return None


def parse_dpkg_output(text: str) -> list[InstalledPackage]:
    """Parse ``dpkg-query`` output, keeping only ``install ok installed`` rows.

    Accepts the 3-column format (Package, Version, Status) and the extended
    5-column format that appends ``source:Package`` and ``source:Version``.
    """
    packages: dict[str, InstalledPackage] = {}
    for line in text.splitlines():
        cols = line.split("\t")
        if len(cols) < 3:
            continue
        name, version, status = cols[0].strip(), cols[1].strip(), cols[2].strip()
        if status != "install ok installed" or not name or not version:
            continue
        source = cols[3].strip() if len(cols) > 3 and cols[3].strip() else name
        source_version = cols[4].strip() if len(cols) > 4 and cols[4].strip() else version
        packages[name] = InstalledPackage(name, version, source, source_version)
    return [packages[k] for k in sorted(packages)]


def list_installed_packages(runner: CommandRunner = run_command) -> list[InstalledPackage] | None:
    result = runner(["dpkg-query", "-W", "-f=" + DPKG_FORMAT])
    if result is None or not result.ok:
        return None
    return parse_dpkg_output(result.stdout)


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


def extract_severity(record: dict[str, Any]) -> str:
    """Deterministic severity: distro rating > CVSS v3 > database_specific > UNKNOWN."""
    severities = record.get("severity") or []
    for entry in severities:
        if str(entry.get("type", "")).lower() == "ubuntu":
            label = normalize_label(str(entry.get("score", "")))
            if label:
                return label
    for affected in record.get("affected") or []:
        for block in ("ecosystem_specific", "database_specific"):
            specific = affected.get(block) or {}
            for key in ("urgency", "severity"):
                if isinstance(specific.get(key), str):
                    label = normalize_label(specific[key])
                    if label:
                        return label
    best: float | None = None
    for entry in severities:
        if str(entry.get("type", "")).upper().startswith("CVSS_V3"):
            score = cvss3_base_score(str(entry.get("score", "")))
            if score is not None and (best is None or score > best):
                best = score
    if best is not None:
        return score_to_severity(best)
    db_specific = record.get("database_specific") or {}
    if isinstance(db_specific.get("severity"), str):
        label = normalize_label(db_specific["severity"])
        if label:
            return label
    return "UNKNOWN"


def normalize_vulnerability(record: dict[str, Any]) -> Vulnerability:
    vuln_id = str(record.get("id", ""))
    haystack = [vuln_id, *(record.get("aliases") or []), *(record.get("upstream") or [])]
    cves = sorted({m for item in haystack for m in _CVE_RE.findall(str(item))})
    summary = str(record.get("summary") or "").strip()
    if not summary:
        details = str(record.get("details") or "").strip()
        summary = details.splitlines()[0] if details else ""
    return Vulnerability(
        id=vuln_id,
        severity=extract_severity(record),
        cves=tuple(cves),
        summary=summary[:200],
        modified=str(record.get("modified", "")),
    )


# --------------------------------------------------------------------------------------
# SQLite cache
# --------------------------------------------------------------------------------------


def default_cache_path() -> Path:
    override = os.environ.get("DEB_SEC_AUDIT_CACHE_DB")
    if override:
        return Path(override)
    base = os.environ.get("XDG_CACHE_HOME")
    root = Path(base) if base else Path.home() / ".cache"
    return root / "deb-sec-audit" / "osv.db"


class LocalOSVCache:
    """SQLite cache of per-package advisory lists and normalised vulnerability records."""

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
            CREATE TABLE IF NOT EXISTS vuln_cache (
                id         TEXT PRIMARY KEY,
                modified   TEXT NOT NULL,
                payload    TEXT NOT NULL,
                fetched_at REAL NOT NULL
            );
            CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
            """
        )
        self._conn.execute(
            "INSERT OR REPLACE INTO meta(key, value) VALUES ('tool_version', ?)", (__version__,)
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
        wanted = sorted(set(ids))
        out: dict[str, Vulnerability] = {}
        for start in range(0, len(wanted), 500):
            chunk = wanted[start : start + 500]
            placeholders = ",".join("?" * len(chunk))
            for vid, payload in self._conn.execute(
                f"SELECT id, payload FROM vuln_cache WHERE id IN ({placeholders})", chunk
            ):
                out[vid] = Vulnerability.from_dict(json.loads(payload))
        return out

    def put_vulns(self, vulns: Iterable[Vulnerability]) -> None:
        now = self.clock()
        self._conn.executemany(
            "INSERT OR REPLACE INTO vuln_cache(id, modified, payload, fetched_at) "
            "VALUES (?, ?, ?, ?)",
            [(v.id, v.modified, json.dumps(v.to_dict(), sort_keys=True), now) for v in vulns],
        )
        self._conn.commit()

    # -- maintenance ----------------------------------------------------------------
    def stats(self) -> dict[str, Any]:
        now = self.clock()
        cutoff = now - self.ttl_seconds
        pkg_total = self._conn.execute("SELECT COUNT(*) FROM package_cache").fetchone()[0]
        pkg_fresh = self._conn.execute(
            "SELECT COUNT(*) FROM package_cache WHERE fetched_at > ?", (cutoff,)
        ).fetchone()[0]
        vuln_total = self._conn.execute("SELECT COUNT(*) FROM vuln_cache").fetchone()[0]
        ecosystems = [
            {"ecosystem": eco, "packages": count}
            for eco, count in self._conn.execute(
                "SELECT ecosystem, COUNT(*) FROM package_cache "
                "GROUP BY ecosystem ORDER BY ecosystem"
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
            "size_bytes": size,
            "ttl_seconds": self.ttl_seconds,
            "package_entries": pkg_total,
            "package_entries_fresh": pkg_fresh,
            "package_entries_stale": pkg_total - pkg_fresh,
            "vulnerability_records": vuln_total,
            "ecosystems": ecosystems,
            "oldest_entry_age_seconds": None if oldest is None else round(now - oldest),
            "newest_entry_age_seconds": None if newest is None else round(now - newest),
        }

    def clear(self) -> int:
        removed = self._conn.execute("SELECT COUNT(*) FROM package_cache").fetchone()[0]
        removed += self._conn.execute("SELECT COUNT(*) FROM vuln_cache").fetchone()[0]
        self._conn.execute("DELETE FROM package_cache")
        self._conn.execute("DELETE FROM vuln_cache")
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
    ecosystem: str,
    cache: LocalOSVCache,
    *,
    client: OSVClient | None = None,
    offline: bool = False,
) -> CVEScanResult:
    """Resolve advisories for ``packages`` using the cache first, then OSV for misses.

    In ``offline`` mode no network client is used; stale cache entries are accepted
    and packages never cached are counted in ``uncached``.
    """
    result = CVEScanResult(ecosystem=ecosystem, packages_scanned=len(packages), offline=offline)
    sources = sorted({(p.source, p.source_version) for p in packages})
    cached = cache.load_ecosystem(ecosystem, allow_stale=offline)

    resolved: dict[tuple[str, str], list[str]] = {}
    misses: list[tuple[str, str]] = []
    for key in sources:
        if key in cached:
            resolved[key] = cached[key]
            result.cache_hits += 1
        else:
            misses.append(key)
    result.cache_misses = len(misses)

    known_vulns: dict[str, Vulnerability] = {}
    if offline:
        result.uncached = len(misses)
        all_ids = {vid for ids in resolved.values() for vid in ids}
        known_vulns.update(cache.get_vulns(all_ids))
    else:
        own_client = client is None
        client = client or OSVClient()
        try:
            if misses:
                _fetch_misses(misses, ecosystem, cache, client, resolved, known_vulns, result)
            all_ids = {vid for ids in resolved.values() for vid in ids}
            known_vulns.update(cache.get_vulns(all_ids - known_vulns.keys()))
            # Backfill advisory details that a previous run failed to fetch.
            backfill = sorted(all_ids - known_vulns.keys())
            if backfill:
                records, errors = client.get_vulns(backfill)
                normalized = [normalize_vulnerability(r) for r in records]
                cache.put_vulns(normalized)
                known_vulns.update({v.id: v for v in normalized})
                if errors:
                    result.errors.append(f"{len(errors)} advisory detail lookups failed")
        finally:
            if own_client:
                client.close()

    by_source: dict[tuple[str, str], tuple[Vulnerability, ...]] = {}
    for key, ids in resolved.items():
        if ids:
            vulns = [known_vulns.get(vid) or Vulnerability(id=vid) for vid in set(ids)]
            by_source[key] = tuple(
                sorted(
                    inherit_notice_severity(vulns),
                    key=lambda v: (-SEVERITY_ORDER[v.severity], v.id),
                )
            )

    for pkg in packages:
        vulns = by_source.get((pkg.source, pkg.source_version))
        if vulns:
            result.findings.append(
                PackageFinding(pkg.name, pkg.version, pkg.source, pkg.source_version, vulns)
            )
    result.findings.sort(key=lambda f: (-SEVERITY_ORDER[f.max_severity], f.package))
    return result


def inherit_notice_severity(vulns: Sequence[Vulnerability]) -> list[Vulnerability]:
    """Give severity-less notices (e.g. ``USN-*``, ``DSA-*``) the highest severity
    among sibling advisories for the same package that share a CVE identifier."""
    by_cve: dict[str, int] = {}
    for v in vulns:
        if v.severity != "UNKNOWN":
            for cve in v.cves:
                by_cve[cve] = max(by_cve.get(cve, 0), SEVERITY_ORDER[v.severity])
    names = {rank: name for name, rank in SEVERITY_ORDER.items()}
    out: list[Vulnerability] = []
    for v in vulns:
        ranks = [by_cve[c] for c in v.cves if c in by_cve]
        if v.severity == "UNKNOWN" and ranks:
            v = Vulnerability(v.id, names[max(ranks)], v.cves, v.summary, v.modified)
        out.append(v)
    return out


def _fetch_misses(
    misses: list[tuple[str, str]],
    ecosystem: str,
    cache: LocalOSVCache,
    client: OSVClient,
    resolved: dict[tuple[str, str], list[str]],
    known_vulns: dict[str, Vulnerability],
    result: CVEScanResult,
) -> None:
    queries = [
        {"package": {"name": name, "ecosystem": ecosystem}, "version": version}
        for name, version in misses
    ]
    try:
        batch = client.query_batch(queries)
    except (httpx.HTTPError, ValueError) as exc:
        result.errors.append(f"OSV querybatch failed: {exc}")
        result.uncached = len(misses)
        return

    stubs: dict[str, str] = {}
    entries: list[tuple[str, str, list[str]]] = []
    for (name, version), vulns in zip(misses, batch, strict=True):
        ids = sorted({str(v["id"]) for v in vulns if v.get("id")})
        for v in vulns:
            if v.get("id"):
                stubs[str(v["id"])] = str(v.get("modified", ""))
        resolved[(name, version)] = ids
        entries.append((name, version, ids))

    cached_vulns = cache.get_vulns(stubs)
    to_fetch = [
        vid
        for vid, modified in stubs.items()
        if vid not in cached_vulns or (modified and cached_vulns[vid].modified != modified)
    ]
    known_vulns.update({k: v for k, v in cached_vulns.items() if k not in to_fetch})
    if to_fetch:
        records, errors = client.get_vulns(to_fetch)
        normalized = [normalize_vulnerability(r) for r in records]
        cache.put_vulns(normalized)
        known_vulns.update({v.id: v for v in normalized})
        if errors:
            result.errors.append(f"{len(errors)} advisory detail lookups failed")
    cache.put_packages(ecosystem, entries)
