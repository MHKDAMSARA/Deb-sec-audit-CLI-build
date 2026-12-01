from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest

from conftest import FakeRunner, ok
from deb_sec_audit.cve_scanner import (
    CACHE_TTL_SECONDS,
    InstalledPackage,
    LocalOSVCache,
    OSVClient,
    Vulnerability,
    cvss3_base_score,
    detect_ecosystem,
    extract_severity,
    inherit_notice_severity,
    list_installed_packages,
    normalize_vulnerability,
    parse_dpkg_output,
    parse_os_release,
    scan_packages,
)

UBUNTU_2204 = """\
PRETTY_NAME="Ubuntu 22.04.4 LTS"
NAME="Ubuntu"
VERSION_ID="22.04"
VERSION="22.04.4 LTS (Jammy Jellyfish)"
ID=ubuntu
ID_LIKE=debian
"""

DEBIAN_12 = """\
PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"
NAME="Debian GNU/Linux"
VERSION_ID="12"
VERSION="12 (bookworm)"
ID=debian
"""


class Clock:
    def __init__(self, now: float = 1_700_000_000.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now


# ---------------------------------------------------------------- os-release / ecosystem


@pytest.mark.parametrize(
    ("content", "expected"),
    [
        (UBUNTU_2204, "Ubuntu:22.04:LTS"),
        (UBUNTU_2204.replace("22.04", "24.04"), "Ubuntu:24.04:LTS"),
        ('ID=ubuntu\nVERSION_ID="26.04"\nVERSION="26.04 LTS"\n', "Ubuntu:26.04:LTS"),
        ('ID=ubuntu\nVERSION_ID="24.10"\nVERSION="24.10 (Oracular)"\n', "Ubuntu:24.10"),
        (DEBIAN_12, "Debian:12"),
        ('ID=debian\nVERSION_ID="11"\n', "Debian:11"),
        ('ID=debian\nVERSION_ID="13"\n', "Debian:13"),
        ("ID=fedora\nVERSION_ID=40\n", None),
    ],
)
def test_detect_ecosystem(tmp_path: Path, content: str, expected: str | None) -> None:
    path = tmp_path / "os-release"
    path.write_text(content)
    assert detect_ecosystem(parse_os_release(path)) == expected


def test_parse_os_release_missing(tmp_path: Path) -> None:
    assert parse_os_release(tmp_path / "missing") == {}


# ---------------------------------------------------------------- dpkg


DPKG_OUT = (
    "openssh-server\t1:8.9p1-3ubuntu0.6\tinstall ok installed\topenssh\t1:8.9p1-3ubuntu0.6\n"
    "openssh-client\t1:8.9p1-3ubuntu0.6\tinstall ok installed\topenssh\t1:8.9p1-3ubuntu0.6\n"
    "libssl3\t3.0.2-0ubuntu1.15\tinstall ok installed\topenssl\t3.0.2-0ubuntu1.15\n"
    "removed-pkg\t1.0\tdeinstall ok config-files\tremoved-pkg\t1.0\n"
    "half\t2.0\tinstall ok half-configured\t\t\n"
    "bash\t5.1-6ubuntu1\tinstall ok installed\n"
    "malformed line\n"
)


def test_parse_dpkg_output_filters_installed() -> None:
    pkgs = parse_dpkg_output(DPKG_OUT)
    assert [p.name for p in pkgs] == ["bash", "libssl3", "openssh-client", "openssh-server"]
    bash = pkgs[0]
    assert bash.source == "bash" and bash.source_version == "5.1-6ubuntu1"
    assert pkgs[1].source == "openssl"


def test_list_installed_packages_missing_dpkg() -> None:
    assert list_installed_packages(FakeRunner({})) is None
    assert len(list_installed_packages(FakeRunner({("dpkg-query",): ok(DPKG_OUT)}))) == 4


# ---------------------------------------------------------------- severity


def test_cvss3_scores() -> None:
    assert cvss3_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == 9.8
    assert cvss3_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H") == 10.0
    assert cvss3_base_score("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N") == 5.5
    assert cvss3_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N") == 0.0
    assert cvss3_base_score("CVSS:4.0/AV:N") is None


CRITICAL_VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


def test_extract_severity_precedence() -> None:
    ubuntu = {
        "severity": [
            {"type": "Ubuntu", "score": "medium"},
            {"type": "CVSS_V3", "score": CRITICAL_VECTOR},
        ]
    }
    assert extract_severity(ubuntu) == "MEDIUM"
    debian = {"affected": [{"ecosystem_specific": {"urgency": "low**"}}]}
    assert extract_severity(debian) == "LOW"
    cvss = {"severity": [{"type": "CVSS_V3", "score": CRITICAL_VECTOR}]}
    assert extract_severity(cvss) == "CRITICAL"
    assert extract_severity({"database_specific": {"severity": "HIGH"}}) == "HIGH"
    assert extract_severity({}) == "UNKNOWN"


def test_normalize_vulnerability_extracts_cves() -> None:
    vuln = normalize_vulnerability(
        {
            "id": "UBUNTU-CVE-2024-0001",
            "aliases": ["CVE-2024-0001"],
            "upstream": ["CVE-2024-0002"],
            "details": "First line.\nSecond line.",
            "modified": "2024-01-01T00:00:00Z",
        }
    )
    assert vuln.cves == ("CVE-2024-0001", "CVE-2024-0002")
    assert vuln.summary == "First line."


# ---------------------------------------------------------------- cache


def test_cache_hit_miss_and_ttl(tmp_path: Path) -> None:
    clock = Clock()
    with LocalOSVCache(tmp_path / "osv.db", clock=clock) as cache:
        assert cache.get_package("Debian:12", "openssl", "3.0.11-1") is None  # miss
        cache.put_package("Debian:12", "openssl", "3.0.11-1", ["DSA-0001-1"])
        assert cache.get_package("Debian:12", "openssl", "3.0.11-1") == ["DSA-0001-1"]  # hit
        clock.now += CACHE_TTL_SECONDS + 1
        assert cache.get_package("Debian:12", "openssl", "3.0.11-1") is None  # expired
        assert cache.get_package("Debian:12", "openssl", "3.0.11-1", allow_stale=True) == [
            "DSA-0001-1"
        ]
        stats = cache.stats()
        assert stats["package_entries"] == 1
        assert stats["package_entries_stale"] == 1
        assert cache.clear() == 1
        assert cache.stats()["package_entries"] == 0


def test_cache_persists_across_connections(tmp_path: Path) -> None:
    db = tmp_path / "nested" / "osv.db"
    with LocalOSVCache(db) as cache:
        cache.put_package("Ubuntu:22.04:LTS", "openssl", "1", [])
    with LocalOSVCache(db) as cache:
        assert cache.get_package("Ubuntu:22.04:LTS", "openssl", "1") == []


# ---------------------------------------------------------------- scanner with mock OSV


PKGS = [
    InstalledPackage("libssl3", "3.0.2-0ubuntu1.15", "openssl", "3.0.2-0ubuntu1.15"),
    InstalledPackage("openssl", "3.0.2-0ubuntu1.15", "openssl", "3.0.2-0ubuntu1.15"),
    InstalledPackage("bash", "5.1-6ubuntu1", "bash", "5.1-6ubuntu1"),
]

VULN_RECORD = {
    "id": "UBUNTU-CVE-2024-0001",
    "aliases": ["CVE-2024-0001"],
    "summary": "Generic test advisory",
    "modified": "2024-01-01T00:00:00Z",
    "severity": [{"type": "Ubuntu", "score": "high"}],
}


class MockOSV:
    def __init__(self) -> None:
        self.batch_calls = 0
        self.detail_calls = 0
        self.batch_sizes: list[int] = []

    def handler(self, request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/querybatch"):
            self.batch_calls += 1
            queries = json.loads(request.content)["queries"]
            self.batch_sizes.append(len(queries))
            results = []
            for q in queries:
                if q["package"]["name"] == "openssl":
                    results.append(
                        {"vulns": [{"id": VULN_RECORD["id"], "modified": VULN_RECORD["modified"]}]}
                    )
                else:
                    results.append({})
            return httpx.Response(200, json={"results": results})
        if "/vulns/" in request.url.path:
            self.detail_calls += 1
            return httpx.Response(200, json=VULN_RECORD)
        return httpx.Response(404)


def test_scan_online_then_cached_then_offline(tmp_path: Path) -> None:
    mock = MockOSV()
    client = OSVClient(transport=httpx.MockTransport(mock.handler))
    with LocalOSVCache(tmp_path / "osv.db") as cache:
        first = scan_packages(PKGS, "Ubuntu:22.04:LTS", cache, client=client)
        assert first.cache_misses == 2 and first.cache_hits == 0
        assert mock.batch_calls == 1 and mock.detail_calls == 1
        assert [f.package for f in first.findings] == ["libssl3", "openssl"]
        assert first.findings[0].max_severity == "HIGH"
        assert first.findings[0].cves == ["CVE-2024-0001"]

        second = scan_packages(PKGS, "Ubuntu:22.04:LTS", cache, client=client)
        assert second.cache_hits == 2 and second.cache_misses == 0
        assert mock.batch_calls == 1 and mock.detail_calls == 1  # no new network calls

    def no_network(request: httpx.Request) -> httpx.Response:
        raise AssertionError("offline mode must not touch the network")

    with LocalOSVCache(tmp_path / "osv.db") as cache:
        offline = scan_packages(
            [*PKGS, InstalledPackage("curl", "7.81", "curl", "7.81")],
            "Ubuntu:22.04:LTS",
            cache,
            client=OSVClient(transport=httpx.MockTransport(no_network)),
            offline=True,
        )
    assert offline.offline
    assert offline.uncached == 1
    assert offline.findings[0].vulnerabilities[0].severity == "HIGH"


def test_scan_batches_in_chunks_of_100(tmp_path: Path) -> None:
    mock = MockOSV()
    pkgs = [InstalledPackage(f"pkg{i:03d}", "1.0", f"pkg{i:03d}", "1.0") for i in range(250)]
    with LocalOSVCache(tmp_path / "osv.db") as cache:
        result = scan_packages(
            pkgs, "Debian:12", cache, client=OSVClient(transport=httpx.MockTransport(mock.handler))
        )
    assert mock.batch_sizes == [100, 100, 50]
    assert result.findings == []


def test_scan_network_error_degrades(tmp_path: Path) -> None:
    def boom(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("unreachable", request=request)

    with LocalOSVCache(tmp_path / "osv.db") as cache:
        result = scan_packages(
            PKGS, "Debian:12", cache, client=OSVClient(transport=httpx.MockTransport(boom))
        )
        assert result.errors and "querybatch failed" in result.errors[0]
        assert result.uncached == 2
        assert cache.stats()["package_entries"] == 0  # failures are never cached


def test_notice_inherits_sibling_severity() -> None:
    vulns = [
        Vulnerability("UBUNTU-CVE-2024-0001", "HIGH", ("CVE-2024-0001",)),
        Vulnerability("UBUNTU-CVE-2024-0002", "LOW", ("CVE-2024-0002",)),
        Vulnerability("USN-0001-1", "UNKNOWN", ("CVE-2024-0001", "CVE-2024-0002")),
        Vulnerability("USN-0002-1", "UNKNOWN", ("CVE-2024-9999",)),
    ]
    out = {v.id: v.severity for v in inherit_notice_severity(vulns)}
    assert out["USN-0001-1"] == "HIGH"
    assert out["USN-0002-1"] == "UNKNOWN"
