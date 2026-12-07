"""macOS CVE scan backed by the SOFA feed (Simple Organized Feed for Apple Software
Updates, maintained by the Mac Admins Open Source community).

SOFA lists every macOS security release with the CVEs Apple fixed in it and which
of them were actively exploited. A CVE is **missing** on this Mac when it is fixed by
a release of the installed major version (macOS 26.x for 26.7.2) that is newer than
the installed version. Each missing release becomes one finding.

Apple publishes no CVSS scores, so scores come from the CVE records (CISA's ADP adds
CVSS v3.1 to most Apple CVEs). Exploited flags are SOFA's plus the CISA KEV catalog.

Apple patches the newest macOS version and, in practice, the two before it: a Mac on
an older major version is reported as unsupported, since CVEs fixed in newer majors
may still affect it.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

import httpx

from deb_sec_audit._utils import one_line
from deb_sec_audit.cve_scanner import (
    SEVERITY_ORDER,
    CVEScanResult,
    LocalOSVCache,
    OSPatchStatus,
    PackageFinding,
    Vulnerability,
    score_to_severity,
)
from deb_sec_audit.os_advisories import (
    CVE_RECORDS_URL,
    KEV_URL,
    FeedClient,
    load_cve_details,
    load_kev,
)

SOFA_URL = "https://sofafeed.macadmins.io/v1/macos_data_feed.json"
SOFA_FEED = "sofa"
#: Apple ships security fixes for the newest macOS and (in practice) the two before it.
SUPPORTED_MAJORS = 3

_VERSION = re.compile(r"^\s*(\d+(?:\.\d+)*)\s*(?:\(([a-z])\))?\s*$")

VersionKey = tuple[tuple[int, int, int], str]


def version_key(text: str) -> VersionKey | None:
    """``"26.7.2"`` -> ``((26, 7, 2), "")``; ``"13.4.1 (a)"`` -> ``((13, 4, 1), "a")``.

    The letter of a Rapid Security Response sorts after the release it patches.
    """
    match = _VERSION.match(str(text or ""))
    if match is None:
        return None
    parts = [int(p) for p in match.group(1).split(".")][:3]
    parts += [0] * (3 - len(parts))
    return (parts[0], parts[1], parts[2]), match.group(2) or ""


@dataclass(frozen=True)
class MacHost:
    version: str
    build: str = ""
    #: ``ProductVersionExtra``: a Rapid Security Response such as ``(a)``.
    rsr: str = ""

    @property
    def label(self) -> str:
        return f"{self.version} {self.rsr}".strip()

    @property
    def key(self) -> VersionKey | None:
        return version_key(self.label)


def mac_host(os_facts: dict[str, Any]) -> MacHost | None:
    version = str(os_facts.get("product_version") or "").strip()
    if version_key(version) is None:
        return None
    return MacHost(
        version=version,
        build=str(os_facts.get("build") or "").strip(),
        rsr=str(os_facts.get("extra") or "").strip(),
    )


def slim_feed(data: dict[str, Any]) -> list[dict[str, Any]]:
    """Keep the OS versions, their releases, CVEs and exploited flags from SOFA."""
    out: list[dict[str, Any]] = []
    for entry in data.get("OSVersions") or []:
        if not isinstance(entry, dict):
            continue
        latest = entry.get("Latest") or {}
        releases = []
        for rel in entry.get("SecurityReleases") or []:
            if not isinstance(rel, dict) or version_key(str(rel.get("ProductVersion"))) is None:
                continue
            cves = rel.get("CVEs") or {}
            exploited = set(rel.get("ActivelyExploitedCVEs") or [])
            releases.append(
                {
                    "name": one_line(rel.get("UpdateName") or f"macOS {rel.get('ProductVersion')}"),
                    "version": str(rel.get("ProductVersion")),
                    "date": str(rel.get("ReleaseDate") or "")[:10],
                    "url": str(rel.get("SecurityInfo") or ""),
                    "cves": {
                        str(cve): bool(flag) or cve in exploited
                        for cve, flag in (cves.items() if isinstance(cves, dict) else [])
                    },
                }
            )
        latest_version = str(latest.get("ProductVersion") or "")
        latest_key = version_key(latest_version)
        if latest_key is None and releases:
            latest_version = releases[0]["version"]
            latest_key = version_key(latest_version)
        if latest_key is None:
            continue
        out.append(
            {
                "name": one_line(entry.get("OSVersion") or f"macOS {latest_key[0][0]}"),
                "major": latest_key[0][0],
                "latest": {
                    "version": latest_version,
                    "build": str(latest.get("Build") or ""),
                    "date": str(latest.get("ReleaseDate") or "")[:10],
                },
                "releases": releases,
            }
        )
    return out


def _load_feed(
    cache: LocalOSVCache, client: FeedClient | None, *, offline: bool, result: CVEScanResult
) -> list[dict[str, Any]] | None:
    cached = cache.get_feed(SOFA_FEED, "macos")
    if cached is not None and (offline or cache.fresh(cached[1])):
        result.cache_hits += 1
        return list(cached[0])
    if offline or client is None:
        if cached is not None:
            result.cache_hits += 1
            return list(cached[0])
        result.uncached += 1
        result.errors.append("macOS CVE scan skipped: the SOFA feed is not cached (offline mode)")
        return None
    result.cache_misses += 1
    try:
        feed = slim_feed(client.get_json(SOFA_URL))
    except (httpx.HTTPError, ValueError, AttributeError) as exc:
        if cached is not None:
            result.errors.append(f"SOFA feed refresh failed ({exc}); using the cached feed")
            return list(cached[0])
        result.errors.append(f"macOS CVE scan skipped: SOFA feed unavailable ({exc})")
        return None
    if not feed:
        result.errors.append("macOS CVE scan skipped: the SOFA feed lists no macOS versions")
        return None
    cache.put_feed(SOFA_FEED, "macos", feed)
    return feed


def scan_macos(
    host: MacHost,
    cache: LocalOSVCache,
    *,
    client: FeedClient | None = None,
    offline: bool = False,
) -> CVEScanResult:
    """Find the CVEs fixed in macOS releases newer than this Mac's version."""
    result = CVEScanResult(
        ecosystem="Apple:macOS",
        ecosystems=["Apple:macOS"],
        packages_scanned=1,
        offline=offline,
        resolution_counts={"os": 1},
        source="apple",
    )
    host_key = host.key
    major = host_key[0][0] if host_key else 0
    patch = OSPatchStatus(
        vendor="Apple",
        product=f"macOS {major}",
        installed=host.label,
        data_sources=[SOFA_URL, CVE_RECORDS_URL, KEV_URL],
    )
    result.os_patch = patch
    own_client = client is None and not offline
    http = None if offline else (client or FeedClient())
    try:
        feed = _load_feed(cache, http, offline=offline, result=result)
        if feed is None or host_key is None:
            return result
        _evaluate(feed, host, host_key, cache, http, offline, result, patch)
    finally:
        if own_client and http is not None:
            http.close()
    return result


def _evaluate(
    feed: list[dict[str, Any]],
    host: MacHost,
    host_key: VersionKey,
    cache: LocalOSVCache,
    http: FeedClient | None,
    offline: bool,
    result: CVEScanResult,
    patch: OSPatchStatus,
) -> None:
    majors = sorted({entry["major"] for entry in feed}, reverse=True)
    entry = next((e for e in feed if e["major"] == host_key[0][0]), None)
    newest = next(e for e in feed if e["major"] == majors[0])
    if entry is None:
        patch.supported = False
        result.notes.append(
            f"macOS {host_key[0][0]} is not in the SOFA feed: Apple no longer publishes "
            f"security updates for it; upgrade to macOS {newest['name']}"
        )
        return
    patch.product = f"macOS {entry['name']}"
    patch.supported = entry["major"] in majors[:SUPPORTED_MAJORS]
    patch.latest = entry["latest"]["version"]
    patch.latest_release = entry["latest"]["date"] or None
    patch.latest_update = next(
        (r["name"] for r in entry["releases"] if r["version"] == patch.latest),
        f"macOS {patch.latest}",
    )
    if not patch.supported:
        result.notes.append(
            f"{patch.product} no longer receives security updates (Apple patches the three "
            f"newest macOS versions): upgrade to macOS {newest['name']}"
        )

    newer = sorted(
        (r for r in entry["releases"] if (version_key(r["version"]) or host_key) > host_key),
        key=lambda r: version_key(r["version"]) or host_key,
    )  # oldest first: each CVE is attributed to the first release that fixes it
    patch.checked_releases = [r["version"] for r in reversed(newer)] or [host.label]
    patch.missing_updates = [r["name"] for r in reversed(newer)]
    patch.determined = True
    first_fix: dict[str, dict[str, Any]] = {}
    for release in newer:
        for cve in release["cves"]:
            first_fix.setdefault(cve, release)
    if not first_fix:
        return

    details, notes = load_cve_details(sorted(first_fix), cache, http, offline=offline)
    result.notes.extend(notes)
    kev, kev_note = load_kev(cache, http, offline=offline)
    if kev_note:
        result.notes.append(kev_note)

    by_release: dict[str, list[Vulnerability]] = {}
    for cve, release in sorted(first_fix.items()):
        info = details.get(cve)
        score = info.score if info else None
        if score is not None and score > 0:
            label, source = score_to_severity(score), "cvss"
        else:
            label, source, score = "UNKNOWN", "none", None
        summary = (info.summary if info and info.summary else "") or f"Fixed in {release['name']}"
        by_release.setdefault(release["version"], []).append(
            Vulnerability(
                id=cve,
                severity=label,
                cves=(cve,),
                summary=summary,
                severity_source=source,
                score=score,
                cvss_score=score,
                exploited=release["cves"][cve] or cve in kev,
                fixed_in=release["name"],
                url=release["url"],
            )
        )
    for release in newer:
        vulns = by_release.get(release["version"])
        if not vulns:
            continue
        vulns.sort(key=lambda v: (-SEVERITY_ORDER[v.severity], -v.base_score, v.id))
        result.findings.append(
            PackageFinding(
                package=release["name"],
                version=host.label,
                source=patch.product,
                source_version=release["version"],
                vulnerabilities=tuple(vulns),
                resolution="apple",
            )
        )
    result.findings.sort(key=lambda f: (-SEVERITY_ORDER[f.max_severity], -f.base_score, f.package))
