"""Windows OS CVE scan backed by the Microsoft Security Update Guide (MSRC).

1. The host's MSRC product name comes from the collected OS facts (client or server,
   build, ``DisplayVersion``, Server Core, native CPU architecture), for example
   ``Windows 11 Version 24H2 for x64-based Systems`` or ``Windows Server 2025``.
2. Starting with the newest monthly release, the Security Update Guide API lists
   every CVE fixed for that product, with Microsoft's severity, the CVSS score and the
   KB articles and build numbers that fix it.
3. A CVE is **fixed** on this host when the installed build (``10.0.<build>.<UBR>``)
   is at least the lowest build of a regular security update that fixes it, or when
   one of its KB articles is installed. Hotpatch updates count only when installed:
   their build numbers sit below the regular cumulative update of the same month.
4. Cumulative updates contain every earlier fix, so the walk stops at the first month
   in which every CVE is fixed, at most :data:`MAX_MONTHS` months back.

Missing CVEs are grouped by component, taken from the CVE title (``Windows SMB
Server Remote Code Execution Vulnerability`` -> ``Windows SMB Server``), so the
correlator can match components to listening services. Exploited-in-the-wild flags
come from the CISA KEV catalog.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote, urlencode

import httpx

from deb_sec_audit.cve_scanner import (
    SEVERITY_ORDER,
    CVEScanResult,
    LocalOSVCache,
    OSPatchStatus,
    PackageFinding,
    Vulnerability,
    score_to_severity,
)
from deb_sec_audit.os_advisories import KEV_URL, FeedClient, load_kev

SUG_API = "https://api.msrc.microsoft.com/sug/v2.0/en-US"
CVRF_UPDATES_URL = "https://api.msrc.microsoft.com/cvrf/v3.0/updates"
CVE_PAGE = "https://msrc.microsoft.com/update-guide/vulnerability/{cve}"
CATALOG_PAGE = "https://www.catalog.update.microsoft.com/Search.aspx?q=KB{kb}"
MAX_MONTHS = 24
DETAIL_BATCH = 50
MAX_PAGES = 50

RELEASES_FEED = "msrc-releases"
PRODUCT_FEED = "msrc-product"
ROWS_FEED = "msrc-rows"
DETAIL_FEED = "msrc-cve"
WINDOWS_FEED = "msrc-windows-out"
PRODUCT_TTL = 30 * 24 * 60 * 60
DETAIL_TTL = 7 * 24 * 60 * 60
#: Releases searched for a product's spelling. MSRC opens a month's release with its
#: first CVE (often Azure or open source), days before Patch Tuesday: skip past those.
RESOLVE_RELEASES = 6
#: Every Patch Tuesday updates Windows Server, which is supported for a decade; its
#: presence tells a month whose Windows updates are out from one that only opened.
SERVER_PROBE = "Windows Server 20"

FIXED, MISSING, UNKNOWN = "fixed", "missing", "unknown"

#: Server releases by build number, for captions without a year.
SERVER_BY_BUILD: dict[int, str] = {
    26100: "Windows Server 2025",
    20348: "Windows Server 2022",
    17763: "Windows Server 2019",
    14393: "Windows Server 2016",
    9600: "Windows Server 2012 R2",
    9200: "Windows Server 2012",
}
SERVER_23H2_BUILD = 25398
SERVER_23H2 = "Windows Server 2022, 23H2 Edition"
SERVER_CORE = " (Server Core installation)"
#: ``PROCESSOR_ARCHITECTURE`` -> the suffix MSRC uses in client product names.
ARCH_SUFFIX: dict[str, str] = {
    "AMD64": "x64-based Systems",
    "ARM64": "ARM64-based Systems",
    "X86": "32-bit Systems",
}
MSRC_SEVERITY: dict[str, str] = {
    "critical": "CRITICAL",
    "important": "HIGH",
    "moderate": "MEDIUM",
    "low": "LOW",
}
_IMPACT_SUFFIX = re.compile(
    r"\s+(?:Remote Code Execution|Elevation of Privilege|Information Disclosure|"
    r"Denial of Service|Security Feature Bypass|Spoofing|Tampering)\s+Vulnerability\s*$",
    re.IGNORECASE,
)
_BUILD = re.compile(r"^\d+\.\d+\.\d+\.\d+$")
#: A release ID: ``2026-Nov``, but MSRC has also served ``Dec-2026``, ``2018-FEB`` and
#: ``2017-May-B``. IDs end up in fix-script comments, so nothing else is accepted.
_RELEASE_ID = re.compile(r"[0-9A-Za-z-]{1,20}")


# --------------------------------------------------------------------------------------
# Host identity
# --------------------------------------------------------------------------------------


def _int(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.strip().isdigit():
        return int(value.strip())
    return None


def parse_build(text: Any) -> tuple[int, int, int, int] | None:
    """``"10.0.26100.2605"`` -> ``(10, 0, 26100, 2605)``; ``None`` if malformed."""
    value = str(text or "").strip()
    if not _BUILD.match(value):
        return None
    a, b, c, d = (int(part) for part in value.split("."))
    return a, b, c, d


def _build_text(build: tuple[int, ...]) -> str:
    return ".".join(str(part) for part in build)


def msrc_product_name(os_facts: dict[str, Any]) -> str | None:
    """The Security Update Guide product name for this Windows installation."""
    build = _int(os_facts.get("build"))
    if build is None:
        return None
    caption = str(os_facts.get("caption") or "")
    installation = str(os_facts.get("installation_type") or "").strip().lower()
    product_type = _int(os_facts.get("product_type")) or 1
    if product_type != 1 or installation.startswith("server") or "Server" in caption:
        if build == SERVER_23H2_BUILD:
            return SERVER_23H2 + SERVER_CORE  # 23H2 shipped as Server Core only
        match = re.search(r"Windows Server (\d{4}(?: R2)?)", caption)
        name = f"Windows Server {match.group(1)}" if match else SERVER_BY_BUILD.get(build)
        if name is None:
            return None
        return name + SERVER_CORE if installation == "server core" else name
    # Facts from before v0.5 carry no architecture: assume the common x64 case.
    arch = ARCH_SUFFIX.get(str(os_facts.get("arch") or "AMD64").strip().upper())
    if arch is None:
        return None
    if build == 10240:
        return f"Windows 10 for {arch}"
    # DisplayVersion (20H2 and later) names the release; older builds use ReleaseId.
    version = str(os_facts.get("display_version") or os_facts.get("release_id") or "").strip()
    if not version:
        return None
    family = "Windows 11" if build >= 22000 else "Windows 10"
    return f"{family} Version {version} for {arch}"


@dataclass(frozen=True)
class WindowsHost:
    """What the scan compares against MSRC data."""

    product: str
    build: tuple[int, int, int, int]
    #: Installed KB numbers, digits only (``"5046617"``).
    hotfixes: frozenset[str] = frozenset()

    @property
    def build_text(self) -> str:
        return _build_text(self.build)


def windows_host(os_facts: dict[str, Any]) -> WindowsHost | None:
    """Build the scan target from the collected OS facts; ``None`` if incomplete."""
    product = msrc_product_name(os_facts)
    ubr = _int(os_facts.get("ubr"))
    version = str(os_facts.get("version") or "").strip()
    build = parse_build(f"{version}.{ubr}") if version and ubr is not None else None
    if product is None or build is None:
        return None
    raw = os_facts.get("hotfix_ids") or []
    ids = raw if isinstance(raw, list) else [raw]
    hotfixes = frozenset(d for kb in ids if (d := re.sub(r"\D", "", str(kb))))
    return WindowsHost(product, build, hotfixes)


# --------------------------------------------------------------------------------------
# MSRC data
# --------------------------------------------------------------------------------------


def _odata(text: str) -> str:
    return text.replace("'", "''")


def _url(path: str, **params: str) -> str:
    return f"{SUG_API}/{path}?" + urlencode(
        {f"${k}": v for k, v in params.items()}, quote_via=quote
    )


class MSRCClient:
    """The two MSRC endpoints the scan needs, on top of :class:`FeedClient`."""

    def __init__(self, http: FeedClient) -> None:
        self.http = http

    def releases(self) -> list[dict[str, str]]:
        """Monthly releases (``2026-Nov``...), newest first, with their revision dates."""
        data = self.http.get_json(CVRF_UPDATES_URL)
        releases = [
            {
                "id": str(item.get("ID") or ""),
                "initial": str(item.get("InitialReleaseDate") or ""),
                "current": str(item.get("CurrentReleaseDate") or ""),
            }
            for item in data.get("value") or []
            if isinstance(item, dict) and _RELEASE_ID.fullmatch(str(item.get("ID") or ""))
        ]
        return sorted(releases, key=lambda r: (r["initial"], r["id"]), reverse=True)

    def _pages(self, url: str | None, *, max_pages: int = MAX_PAGES) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        pages = 0
        while url and pages < max_pages:
            data = self.http.get_json(url)
            rows += [row for row in data.get("value") or [] if isinstance(row, dict)]
            url = data.get("@odata.nextLink")
            pages += 1
        return rows

    def affected(self, release: str, product: str) -> list[dict[str, Any]]:
        """Rows of ``affectedProduct`` for one product in one release (all pages)."""
        flt = f"releaseNumber eq '{_odata(release)}' and product eq '{_odata(product)}'"
        return self._pages(_url("affectedProduct", filter=flt))

    def has_product(self, release: str, product: str) -> bool:
        """One-row probe. The service sends a next link even with ``$top``: not followed."""
        flt = f"releaseNumber eq '{_odata(release)}' and product eq '{_odata(product)}'"
        return bool(self._pages(_url("affectedProduct", filter=flt, top="1"), max_pages=1))

    def has_windows_updates(self, release: str) -> bool:
        """Whether Windows updates are out in ``release`` yet (one-row probe)."""
        flt = f"releaseNumber eq '{_odata(release)}' and contains(product,'{SERVER_PROBE}')"
        return bool(self._pages(_url("affectedProduct", filter=flt, top="1"), max_pages=1))

    def affected_containing(self, release: str, tokens: Sequence[str]) -> list[dict]:
        """Rows whose product name contains every token (case-sensitive service side)."""
        parts = [f"releaseNumber eq '{_odata(release)}'"]
        parts += [f"contains(product,'{_odata(token)}')" for token in tokens]
        return self._pages(_url("affectedProduct", filter=" and ".join(parts)))

    def details(self, cves: Sequence[str]) -> list[dict[str, Any]]:
        """Title and component tag of each CVE, in batches."""
        rows: list[dict[str, Any]] = []
        for start in range(0, len(cves), DETAIL_BATCH):
            chunk = cves[start : start + DETAIL_BATCH]
            flt = "cveNumber in (" + ",".join(f"'{_odata(c)}'" for c in chunk) + ")"
            rows += self._pages(_url("vulnerability", filter=flt))
        return rows


def slim_row(row: dict[str, Any]) -> dict[str, Any]:
    """Keep what the scan reads from an ``affectedProduct`` row (they are ~2 KB each)."""
    kbs = []
    for kb in row.get("kbArticles") or []:
        if not isinstance(kb, dict):
            continue
        kbs.append(
            {
                "kb": re.sub(r"\D", "", str(kb.get("articleName") or "")),
                "build": str(kb.get("fixedBuildNumber") or "").strip(),
                "hotpatch": "hotpatch" in str(kb.get("downloadName") or "").lower(),
            }
        )
    score = row.get("baseScore")
    try:
        base = float(score) if score not in (None, "") else None
    except (TypeError, ValueError):
        base = None
    return {
        "cve": str(row.get("cveNumber") or ""),
        "severity": str(row.get("severity") or ""),
        "impact": str(row.get("impact") or ""),
        "score": base,
        "vector": str(row.get("vectorString") or ""),
        "kbs": kbs,
    }


def _regular_fixes(row: dict[str, Any]) -> list[tuple[tuple[int, int, int, int], str]]:
    """``(build, kb)`` of the regular (non-hotpatch) security updates fixing ``row``."""
    fixes = []
    for kb in row["kbs"]:
        build = parse_build(kb["build"])
        if build is not None and not kb["hotpatch"]:
            fixes.append((build, kb["kb"]))
    return sorted(fixes)


def row_status(row: dict[str, Any], host: WindowsHost) -> str:
    """``fixed``, ``missing`` or ``unknown`` (no build to compare, KB not installed)."""
    if any(kb["kb"] and kb["kb"] in host.hotfixes for kb in row["kbs"]):
        return FIXED
    fixes = _regular_fixes(row)
    if not fixes:
        return UNKNOWN
    return FIXED if host.build >= fixes[0][0] else MISSING


def component(title: str, tag: str, impact: str) -> str:
    """``Windows SMB Server Remote Code Execution Vulnerability`` -> ``Windows SMB Server``."""
    title = title.strip()
    stripped = _IMPACT_SUFFIX.sub("", title).strip()
    if title and stripped != title:
        return stripped
    if tag.strip():
        return tag.strip()
    return f"Windows ({impact})" if impact else "Windows"


# --------------------------------------------------------------------------------------
# Scan
# --------------------------------------------------------------------------------------


class _Unavailable(Exception):
    """Data needed for the scan is neither cached nor fetchable."""


@dataclass
class _Context:
    cache: LocalOSVCache
    msrc: MSRCClient | None
    offline: bool
    result: CVEScanResult

    def online(self) -> MSRCClient | None:
        return None if self.offline else self.msrc


def _releases(ctx: _Context) -> list[dict[str, str]]:
    cached = ctx.cache.get_feed(RELEASES_FEED, "index")
    if cached is not None and (ctx.offline or ctx.cache.fresh(cached[1])):
        return list(cached[0])
    msrc = ctx.online()
    if msrc is None:
        if cached is not None:
            return list(cached[0])
        raise _Unavailable("the MSRC release list is not cached (offline mode)")
    try:
        releases = msrc.releases()
    except (httpx.HTTPError, ValueError, AttributeError) as exc:
        if cached is not None:
            ctx.result.errors.append(f"MSRC release list refresh failed ({exc}); using cache")
            return list(cached[0])
        raise _Unavailable(f"MSRC release list unavailable ({exc})") from exc
    ctx.cache.put_feed(RELEASES_FEED, "index", releases)
    return releases


def _product_tokens(candidate: str) -> list[str]:
    """Case-stable parts of a product name (MSRC has spelled ``Version`` in both cases)."""
    return [p for p in re.split(r"\s+version\s+", candidate, flags=re.IGNORECASE) if p]


def _resolve_product(ctx: _Context, candidate: str, releases: list[dict[str, str]]) -> str | None:
    """MSRC's exact spelling of ``candidate`` (cached), or ``None`` if it is not listed."""
    key = candidate.lower()
    cached = ctx.cache.get_feed(PRODUCT_FEED, key)
    if cached is not None and (ctx.offline or ctx.cache.fresh(cached[1], PRODUCT_TTL)):
        return str(cached[0]["name"])
    msrc = ctx.online()
    if msrc is None:
        if cached is not None:
            return str(cached[0]["name"])
        raise _Unavailable(f"the MSRC product name for {candidate} is not cached (offline mode)")
    for release in releases[:RESOLVE_RELEASES]:
        try:
            if msrc.has_product(release["id"], candidate):
                names = [candidate]
            else:  # MSRC's spelling differs in case (``Windows 11 version 26H1 ...``)
                rows = msrc.affected_containing(release["id"], _product_tokens(candidate))
                names = sorted({str(r.get("product") or "") for r in rows})
        except (httpx.HTTPError, ValueError, AttributeError) as exc:
            raise _Unavailable(f"MSRC product lookup failed ({exc})") from exc
        exact = next((n for n in names if n.lower() == key), None)
        if exact:
            ctx.cache.put_feed(PRODUCT_FEED, key, {"name": exact})
            return exact
    return None


def _rows(ctx: _Context, product: str, release: dict[str, str]) -> list[dict[str, Any]]:
    """Slim rows for one product and release; reused until MSRC revises the release."""
    key = f"{product.lower()}|{release['id']}"
    cached = ctx.cache.get_feed(ROWS_FEED, key)
    if cached is not None and cached[0].get("current") == release["current"]:
        ctx.result.cache_hits += 1
        return list(cached[0]["rows"])
    msrc = ctx.online()
    if msrc is None:
        if cached is not None:
            ctx.result.cache_hits += 1
            return list(cached[0]["rows"])
        ctx.result.uncached += 1
        raise _Unavailable(f"MSRC data for {release['id']} is not cached (offline mode)")
    ctx.result.cache_misses += 1
    try:
        rows = [slim_row(r) for r in msrc.affected(release["id"], product)]
    except (httpx.HTTPError, ValueError, AttributeError) as exc:
        if cached is not None:
            ctx.result.errors.append(f"MSRC {release['id']} refresh failed ({exc}); using cache")
            return list(cached[0]["rows"])
        raise _Unavailable(f"MSRC data for {release['id']} unavailable ({exc})") from exc
    rows = [r for r in rows if r["cve"]]
    ctx.cache.put_feed(ROWS_FEED, key, {"current": release["current"], "rows": rows})
    return rows


def _windows_out(ctx: _Context, release: dict[str, str]) -> bool | None:
    """Whether ``release`` has Windows updates yet (cached per revision; None: unknown)."""
    cached = ctx.cache.get_feed(WINDOWS_FEED, release["id"])
    if cached is not None and cached[0].get("current") == release["current"]:
        return bool(cached[0]["out"])
    msrc = ctx.online()
    if msrc is not None:
        try:
            out = msrc.has_windows_updates(release["id"])
        except (httpx.HTTPError, ValueError, AttributeError) as exc:
            ctx.result.errors.append(f"MSRC {release['id']} Windows update probe failed ({exc})")
        else:
            entry = {"current": release["current"], "out": out}
            ctx.cache.put_feed(WINDOWS_FEED, release["id"], entry)
            return out
    return None if cached is None else bool(cached[0]["out"])


def _still_supported(ctx: _Context, newer: list[dict[str, str]]) -> tuple[bool | None, str | None]:
    """Is the product still updated? ``newer``: releases after its newest one.

    A newer release counts against it only once that month's Windows updates are out:
    early in a month MSRC's release exists but holds no Windows updates yet.
    """
    unknown = False
    for release in newer:
        out = _windows_out(ctx, release)
        if out:
            return False, release["id"]
        unknown = unknown or out is None
    return (None if unknown else True), None


def _details(ctx: _Context, cves: list[str]) -> dict[str, dict[str, str]]:
    """``{cve: {"title", "tag"}}`` from cache, then the MSRC vulnerability endpoint."""
    cached = ctx.cache.get_feeds(DETAIL_FEED, cves)
    details = {cve: entry[0] for cve, entry in cached.items()}
    msrc = ctx.online()
    stale = [c for c in cves if c not in cached or not ctx.cache.fresh(cached[c][1], DETAIL_TTL)]
    if not stale or msrc is None:
        return details
    try:
        rows = msrc.details(stale)
    except (httpx.HTTPError, ValueError, AttributeError) as exc:
        ctx.result.errors.append(f"MSRC CVE titles unavailable ({exc}): grouped by impact")
        return details
    fetched: dict[str, dict[str, str]] = {}
    for row in rows:
        cve = str(row.get("cveNumber") or "")
        if cve and cve not in fetched:
            fetched[cve] = {
                "title": str(row.get("cveTitle") or ""),
                "tag": str(row.get("tag") or ""),
            }
    ctx.cache.put_feeds(DETAIL_FEED, fetched.items())
    details.update(fetched)
    return details


def _vulnerability(row: dict[str, Any], detail: dict[str, str], exploited: bool) -> Vulnerability:
    cve = row["cve"]
    severity = MSRC_SEVERITY.get(row["severity"].strip().lower())
    score = row["score"]
    if severity is not None:
        label, source, numeric = severity, "vendor", None  # number follows the label
    elif score is not None and score > 0:
        label, source, numeric = score_to_severity(score), "cvss", score
    else:
        label, source, numeric = "UNKNOWN", "none", None
    fixes = _regular_fixes(row)
    fixed_in = f"KB{fixes[0][1]} (build {_build_text(fixes[0][0])})" if fixes else ""
    title = detail.get("title") or f"{row['impact'] or 'Security'} vulnerability"
    return Vulnerability(
        id=cve,
        severity=label,
        cves=(cve,),
        summary=title[:200],
        severity_source=source,
        score=numeric,
        cvss_score=score,
        exploited=exploited,
        fixed_in=fixed_in,
        url=CVE_PAGE.format(cve=cve),
    )


def _latest_update(rows: list[dict[str, Any]]) -> tuple[tuple[int, int, int, int], str] | None:
    """The newest regular security update listed in a release (its cumulative update)."""
    fixes = [fix for row in rows for fix in _regular_fixes(row)]
    return max(fixes) if fixes else None


def scan_windows(
    host: WindowsHost,
    cache: LocalOSVCache,
    *,
    client: FeedClient | None = None,
    offline: bool = False,
    max_months: int = MAX_MONTHS,
) -> CVEScanResult:
    """Find the Windows CVEs this build does not fix yet (never raises on network errors)."""
    label = f"MSRC:{host.product}"
    result = CVEScanResult(
        ecosystem=label,
        ecosystems=[label],
        packages_scanned=1,
        offline=offline,
        resolution_counts={"os": 1},
        source="msrc",
    )
    patch = OSPatchStatus(
        vendor="Microsoft",
        product=host.product,
        installed=host.build_text,
        data_sources=[SUG_API, KEV_URL],
    )
    result.os_patch = patch
    own_client = client is None and not offline
    http = None if offline else (client or FeedClient())
    ctx = _Context(cache, MSRCClient(http) if http else None, offline, result)
    try:
        _walk(ctx, host, patch, max_months, http)
    except _Unavailable as exc:
        result.errors.append(f"Windows CVE scan incomplete: {exc}")
    finally:
        if own_client and http is not None:
            http.close()
    return result


def _walk(
    ctx: _Context,
    host: WindowsHost,
    patch: OSPatchStatus,
    max_months: int,
    http: FeedClient | None,
) -> None:
    result = ctx.result
    releases = _releases(ctx)
    product = _resolve_product(ctx, host.product, releases)
    if product is None:
        patch.supported = False
        result.errors.append(
            f"MSRC lists no security updates for '{host.product}' in its latest releases: "
            "the release may be out of support, or the product name could not be matched"
        )
        return
    patch.product = product

    missing: dict[str, dict[str, Any]] = {}
    fixed_later: set[str] = set()
    newest: dict[str, str] | None = None
    newest_compared = False  # a row of the newest release had a build or KB to compare
    dropped_in: str | None = None
    for index, release in enumerate(releases[:max_months]):
        rows = _rows(ctx, product, release)
        patch.checked_releases.append(release["id"])
        if not rows:
            if newest is None:
                continue  # nothing published for this product this month (yet)
            break  # the product did not exist before this release
        if newest is None:
            newest = release
            patch.supported, dropped_in = _still_supported(ctx, releases[:index])
            latest = _latest_update(rows)
            if latest is not None:
                patch.latest, patch.latest_update = _build_text(latest[0]), f"KB{latest[1]}"
        month_missing = False
        for row in rows:
            status = row_status(row, host)
            if status == UNKNOWN:
                patch.undetermined += 1
                continue
            if release is newest:
                newest_compared = True
            if status == FIXED:
                fixed_later.add(row["cve"])
            else:
                month_missing = True
                if row["cve"] not in fixed_later and row["cve"] not in missing:
                    missing[row["cve"]] = {**row, "release": release["id"]}
        if not month_missing:
            break  # this month's cumulative update is installed: older ones are too
    else:
        if missing and len(releases) > max_months:
            result.notes.append(
                f"Patch level is older than {max_months} months: only the newest "
                f"{max_months} MSRC releases were checked"
            )
    patch.latest_release = newest["id"] if newest else None
    if patch.supported is False:
        result.notes.append(
            f"MSRC published Windows updates in {dropped_in} but none for {product}: "
            "this Windows release may be out of support"
        )

    rows = sorted(missing.values(), key=lambda r: r["cve"])
    updates: dict[str, tuple[tuple[int, int, int, int], str]] = {}
    for row in rows:
        fixes = _regular_fixes(row)
        if fixes:
            build, kb = fixes[-1]
            updates.setdefault(kb, (build, row["release"]))
    patch.missing_updates = [
        f"KB{kb} ({release}, build {_build_text(build)})"
        for kb, (build, release) in sorted(updates.items(), key=lambda i: i[1][0], reverse=True)
    ]
    # "Up to date" needs at least one comparison in the newest release, not only rows
    # whose fix could not be compared (no build listed, KB not installed).
    patch.determined = newest_compared
    if not rows:
        return

    details = _details(ctx, [r["cve"] for r in rows])
    kev, kev_note = load_kev(ctx.cache, http, offline=ctx.offline)
    if kev_note:
        result.notes.append(kev_note)
    groups: dict[str, list[tuple[dict[str, Any], Vulnerability]]] = {}
    for row in rows:
        detail = details.get(row["cve"], {})
        vuln = _vulnerability(row, detail, row["cve"] in kev)
        name = component(detail.get("title", ""), detail.get("tag", ""), row["impact"])
        groups.setdefault(name, []).append((row, vuln))
    for name, items in groups.items():
        vulns = sorted(
            (v for _, v in items), key=lambda v: (-SEVERITY_ORDER[v.severity], -v.base_score, v.id)
        )
        builds = [fix[0] for row, _ in items for fix in _regular_fixes(row)]
        result.findings.append(
            PackageFinding(
                package=name,
                version=host.build_text,
                source=product,
                source_version=_build_text(max(builds)) if builds else "",
                vulnerabilities=tuple(vulns),
                resolution="msrc",
            )
        )
    result.findings.sort(key=lambda f: (-SEVERITY_ORDER[f.max_severity], -f.base_score, f.package))
