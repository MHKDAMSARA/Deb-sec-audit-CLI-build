"""Advisory feeds shared by the Windows and macOS CVE scans.

* **CISA Known Exploited Vulnerabilities (KEV)**: CVEs exploited in the wild (also
  applied to Linux OSV results).
* **CVE records** from the CVE Program's ``cvelistV5`` repository: CVSS scores and a
  one-line impact statement. Apple publishes no CVSS, but CISA's ADP adds a CVSS v3.1
  score to most Apple CVE records.

Everything is cached in the scanner's SQLite database (``feed_cache``), so offline
scans keep working with the last data fetched.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, replace
from typing import Any

import httpx

from deb_sec_audit import __version__
from deb_sec_audit._utils import tls_context
from deb_sec_audit.cve_scanner import CVEScanResult, LocalOSVCache, PackageFinding

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
CVE_RECORDS_URL = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves"
KEV_FEED = "kev"
CVE_FEED = "cve-record"
#: Scored CVE records are re-read weekly; unscored ones daily (CISA may add a score).
CVE_SCORED_TTL = 7 * 24 * 60 * 60
CVE_UNSCORED_TTL = 24 * 60 * 60

_CVE_ID = re.compile(r"CVE-(\d{4})-(\d{4,})")
#: Preference order: CVSS v3.x (what the severity bands are defined on), then v4.0.
_CVSS_KEYS: tuple[tuple[str, ...], ...] = (("cvssV3_1", "cvssV3_0"), ("cvssV4_0",))


class FeedClient:
    """Small synchronous HTTP client for the advisory feeds (injectable transport)."""

    def __init__(
        self,
        *,
        timeout: float = 60.0,
        transport: httpx.BaseTransport | None = None,
        max_workers: int = 8,
    ) -> None:
        self._client = httpx.Client(
            timeout=timeout,
            transport=transport,
            verify=tls_context(),
            follow_redirects=True,
            headers={"User-Agent": f"deb-sec-audit/{__version__}", "Accept": "application/json"},
        )
        self.max_workers = max_workers

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> FeedClient:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def get_json(self, url: str) -> Any:
        response = self._client.get(url)
        response.raise_for_status()
        return response.json()

    def get_many(self, urls: Sequence[str]) -> dict[str, Any]:
        """Fetch several URLs concurrently; a failed URL maps to its exception."""

        def fetch(url: str) -> tuple[str, Any]:
            try:
                return url, self.get_json(url)
            except (httpx.HTTPError, ValueError) as exc:
                return url, exc

        with ThreadPoolExecutor(max_workers=self.max_workers) as pool:
            return dict(pool.map(fetch, urls))


# --------------------------------------------------------------------------------------
# CISA KEV
# --------------------------------------------------------------------------------------


def load_kev(
    cache: LocalOSVCache, client: FeedClient | None, *, offline: bool
) -> tuple[frozenset[str], str | None]:
    """CVE IDs in the KEV catalog, and a note when they are missing or stale."""
    cached = cache.get_feed(KEV_FEED, "catalog")
    cached_ids = frozenset(cached[0].get("ids", [])) if cached else None
    if cached is not None and (offline or cache.fresh(cached[1])):
        return frozenset(cached_ids or ()), None
    if offline or client is None:
        if cached_ids is not None:
            return cached_ids, None
        return frozenset(), "CISA KEV catalog not cached: exploited-in-the-wild flags unavailable"
    try:
        data = client.get_json(KEV_URL)
        ids = sorted(
            {str(v["cveID"]) for v in data.get("vulnerabilities", []) if isinstance(v, dict)}
        )
    except (httpx.HTTPError, ValueError, KeyError, TypeError, AttributeError) as exc:
        if cached_ids is not None:
            return cached_ids, f"CISA KEV refresh failed ({exc}); using the cached catalog"
        return frozenset(), f"CISA KEV catalog unavailable ({exc})"
    cache.put_feed(KEV_FEED, "catalog", {"version": data.get("catalogVersion"), "ids": ids})
    return frozenset(ids), None


def flag_known_exploited(
    result: CVEScanResult,
    cache: LocalOSVCache,
    *,
    offline: bool,
    client: FeedClient | None = None,
) -> None:
    """Mark the Linux (OSV) advisories whose CVEs are in CISA KEV as exploited.

    OSV records carry no such flag (the Windows and macOS scans set it themselves);
    the correlator then rates every such package CRITICAL.
    """
    if not result.findings:
        return
    http = None if offline else (client or FeedClient())
    try:
        kev, note = load_kev(cache, http, offline=offline)
    finally:
        if client is None and http is not None:
            http.close()
    if note:
        result.notes.append(note)
    if kev:
        result.findings = [_flag_finding(f, kev) for f in result.findings]


def _flag_finding(finding: PackageFinding, kev: frozenset[str]) -> PackageFinding:
    vulns = tuple(
        replace(v, exploited=True)
        if not v.exploited and any(c in kev for c in (v.id, *v.cves))
        else v
        for v in finding.vulnerabilities
    )
    return replace(finding, vulnerabilities=vulns)


# --------------------------------------------------------------------------------------
# CVE records (CVSS)
# --------------------------------------------------------------------------------------


@dataclass(frozen=True)
class CVEDetails:
    """What a CVE record adds: a CVSS score (if any provider scored it) and an impact."""

    score: float | None = None
    vector: str = ""
    provider: str = ""
    summary: str = ""

    def to_payload(self) -> dict[str, Any]:
        return {
            "score": self.score,
            "vector": self.vector,
            "provider": self.provider,
            "summary": self.summary,
        }

    @classmethod
    def from_payload(cls, payload: dict[str, Any]) -> CVEDetails:
        score = payload.get("score")
        return cls(
            score=float(score) if isinstance(score, (int, float)) else None,
            vector=str(payload.get("vector") or ""),
            provider=str(payload.get("provider") or ""),
            summary=str(payload.get("summary") or ""),
        )


def cve_record_url(cve: str) -> str | None:
    """``CVE-2026-112410`` -> ``.../cves/2026/112xxx/CVE-2026-112410.json``."""
    match = _CVE_ID.fullmatch(cve)
    if match is None:
        return None
    year, number = match.groups()
    return f"{CVE_RECORDS_URL}/{year}/{int(number) // 1000}xxx/{cve}.json"


def impact_statement(description: str) -> str:
    """The last sentence of a CVE description (Apple ends with the impact)."""
    sentences = [s.strip() for s in re.split(r"(?<=[.!?])\s+", description.strip()) if s.strip()]
    return sentences[-1][:200] if sentences else ""


def details_from_record(record: dict[str, Any]) -> CVEDetails:
    """CVSS (CNA first, then ADPs such as CISA-ADP; v3.x before v4.0) and impact."""
    containers = record.get("containers") or {}
    cna = containers.get("cna") or {}
    blocks = [cna, *(containers.get("adp") or [])]
    description = next(
        (
            str(d.get("value") or "")
            for d in cna.get("descriptions") or []
            if str(d.get("lang", "")).lower().startswith("en")
        ),
        "",
    )
    summary = impact_statement(description)
    for keys in _CVSS_KEYS:
        for block in blocks:
            for metric in block.get("metrics") or []:
                for key in keys:
                    data = metric.get(key) if isinstance(metric, dict) else None
                    if isinstance(data, dict) and isinstance(data.get("baseScore"), (int, float)):
                        provider = (block.get("providerMetadata") or {}).get("shortName") or ""
                        return CVEDetails(
                            score=float(data["baseScore"]),
                            vector=str(data.get("vectorString") or ""),
                            provider=str(provider),
                            summary=summary,
                        )
    return CVEDetails(summary=summary)


def load_cve_details(
    cves: Sequence[str],
    cache: LocalOSVCache,
    client: FeedClient | None,
    *,
    offline: bool,
) -> tuple[dict[str, CVEDetails], list[str]]:
    """Details for ``cves``: cache first, then the CVE record repository."""
    wanted = sorted(set(cves))
    cached = cache.get_feeds(CVE_FEED, wanted)
    details: dict[str, CVEDetails] = {}
    refresh: list[str] = []
    for cve in wanted:
        entry = cached.get(cve)
        if entry is not None:
            item = CVEDetails.from_payload(entry[0])
            ttl = CVE_SCORED_TTL if item.score is not None else CVE_UNSCORED_TTL
            details[cve] = item  # kept as a fallback when a refresh fails
            if offline or cache.fresh(entry[1], ttl):
                continue
        refresh.append(cve)
    notes: list[str] = []
    if not refresh:
        return details, notes
    if offline or client is None:
        missing = sum(1 for cve in refresh if cve not in details)
        if missing:
            notes.append(f"{missing} CVE records not cached: their CVSS scores are unknown")
        return details, notes

    urls = {url: cve for cve in refresh if (url := cve_record_url(cve))}
    fetched: list[tuple[str, dict[str, Any]]] = []
    failed = 0
    for url, outcome in client.get_many(sorted(urls)).items():
        cve = urls[url]
        if isinstance(outcome, httpx.HTTPStatusError) and outcome.response.status_code == 404:
            outcome = {}  # not published yet: remember it as unscored
        if isinstance(outcome, Exception):
            failed += 1
            continue
        item = details_from_record(outcome if isinstance(outcome, dict) else {})
        details[cve] = item
        fetched.append((cve, item.to_payload()))
    cache.put_feeds(CVE_FEED, fetched)
    if failed:
        notes.append(f"{failed} CVE record lookups failed (CVSS from cache where available)")
    return details, notes
