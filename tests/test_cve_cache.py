from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest

from conftest import FakeRunner, ok
from deb_sec_audit.cve_scanner import (
    BAND_MIDPOINT,
    CACHE_TTL_SECONDS,
    DPKG_FORMAT,
    InstalledPackage,
    LocalOSVCache,
    OSVClient,
    PackageFinding,
    Vulnerability,
    cvss3_base_score,
    detect_ecosystem,
    extract_severity,
    extract_severity_details,
    inherit_notice_severity,
    list_installed_packages,
    normalize_vulnerability,
    parse_dpkg_output,
    parse_os_release,
    scan_packages,
    trim_record,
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


# ${Package}\t${Version}\t${source:Package}\t${source:Version}\t${Status}
DPKG_OUT = (
    "openssh-server\t1:8.9p1-3ubuntu0.6\topenssh\t1:8.9p1-3ubuntu0.6\tinstall ok installed\n"
    "openssh-client\t1:8.9p1-3ubuntu0.6\topenssh\t1:8.9p1-3ubuntu0.6\tinstall ok installed\n"
    "libssl3\t3.0.2-0ubuntu1.15\topenssl\t3.0.2-0ubuntu1.15\tinstall ok installed\n"
    "libfoo1\t1.2-3+b1\tfoo\t1.2-3\thold ok installed\n"
    "removed-pkg\t1.0\tremoved-pkg\t1.0\tdeinstall ok config-files\n"
    "half\t2.0\thalf\t2.0\tinstall ok half-configured\n"
    "malformed line\n"
)


def test_dpkg_format_column_order() -> None:
    assert DPKG_FORMAT == (
        "${Package}\\t${Version}\\t${source:Package}\\t${source:Version}\\t${Status}\\n"
    )


def test_parse_dpkg_v02_layout() -> None:
    pkgs = {p.name: p for p in parse_dpkg_output(DPKG_OUT)}
    assert sorted(pkgs) == ["libfoo1", "libssl3", "openssh-client", "openssh-server"]
    assert pkgs["libssl3"].osv_name == "openssl"
    assert pkgs["libssl3"].resolution == "source"
    # binNMU: binary version carries +b1, OSV is queried with the source version
    assert pkgs["libfoo1"].osv_version == "1.2-3"
    assert pkgs["libfoo1"].version == "1.2-3+b1"


def test_parse_dpkg_legacy_layouts_and_binary_fallback() -> None:
    v01 = "libssl3\t3.0.2-1\tinstall ok installed\topenssl\t3.0.2-1\n"
    three_col = "bash\t5.1-6ubuntu1\tinstall ok installed\n"
    empty_source = "curl\t7.81.0-1\t\t\tinstall ok installed\n"
    pkgs = {p.name: p for p in parse_dpkg_output(v01 + three_col + empty_source)}
    assert pkgs["libssl3"].osv_name == "openssl"
    for name in ("bash", "curl"):
        assert pkgs[name].resolution == "binary"
        assert pkgs[name].osv_name == name
        assert pkgs[name].osv_version == pkgs[name].version


def test_list_installed_packages_missing_dpkg() -> None:
    assert list_installed_packages(FakeRunner({})) is None
    runner = FakeRunner({("dpkg-query",): ok(DPKG_OUT)})
    assert len(list_installed_packages(runner)) == 4
    assert runner.calls[0][2] == "-f=" + DPKG_FORMAT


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
        self.queries: list[tuple[str, str]] = []

    def handler(self, request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/querybatch"):
            self.batch_calls += 1
            queries = json.loads(request.content)["queries"]
            self.batch_sizes.append(len(queries))
            self.queries += [(q["package"]["name"], q["version"]) for q in queries]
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


# ---------------------------------------------------------------- v0.2: source resolution


def test_source_resolution_queries_each_source_once(tmp_path: Path) -> None:
    mock = MockOSV()
    pkgs = [
        InstalledPackage("libssl3", "3.0.2-0ubuntu1.15", "openssl", "3.0.2-0ubuntu1.15"),
        InstalledPackage("openssl", "3.0.2-0ubuntu1.15", "openssl", "3.0.2-0ubuntu1.15"),
        InstalledPackage("libssl3", "3.0.2-0ubuntu1.15", "openssl", "3.0.2-0ubuntu1.15"),
        InstalledPackage("libfoo1", "1.2-3+b1", "foo", "1.2-3"),
        InstalledPackage("bash", "5.1-6ubuntu1"),  # no source reported -> binary fallback
    ]
    with LocalOSVCache(tmp_path / "osv.db") as cache:
        result = scan_packages(
            pkgs,
            "Ubuntu:22.04:LTS",
            cache,
            client=OSVClient(transport=httpx.MockTransport(mock.handler)),
        )
    assert sorted(mock.queries) == [
        ("bash", "5.1-6ubuntu1"),
        ("foo", "1.2-3"),
        ("openssl", "3.0.2-0ubuntu1.15"),
    ]
    assert result.packages_scanned == 4  # duplicate binary row collapsed
    assert result.resolution_counts == {"source": 3, "binary": 1}
    assert [(f.package, f.source, f.resolution) for f in result.findings] == [
        ("libssl3", "openssl", "source"),
        ("openssl", "openssl", "source"),
    ]


def test_advisories_deduplicated_per_binary_package(tmp_path: Path) -> None:
    usn = {
        "id": "USN-0001-1",
        "modified": "2024-01-02T00:00:00Z",
        "upstream": ["CVE-2024-0001"],
        "summary": "Generic notice",
    }
    stub = {"id": VULN_RECORD["id"], "modified": VULN_RECORD["modified"]}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/querybatch"):
            results = []
            for q in json.loads(request.content)["queries"]:
                if q.get("page_token") == "page-2":
                    usn_stub = {"id": usn["id"], "modified": usn["modified"]}
                    results.append({"vulns": [stub, usn_stub]})  # repeats page 1's advisory
                elif q["package"]["name"] == "openssl":
                    results.append({"vulns": [stub, stub], "next_page_token": "page-2"})
                else:
                    results.append({})
            return httpx.Response(200, json={"results": results})
        vuln_id = request.url.path.rsplit("/", 1)[-1]
        return httpx.Response(200, json=VULN_RECORD if vuln_id == VULN_RECORD["id"] else usn)

    with LocalOSVCache(tmp_path / "osv.db") as cache:
        result = scan_packages(
            PKGS,
            "Ubuntu:22.04:LTS",
            cache,
            client=OSVClient(transport=httpx.MockTransport(handler)),
        )
    findings = {f.package: f for f in result.findings}
    for name in ("libssl3", "openssl"):  # every binary built from the source is covered
        ids = [v.id for v in findings[name].vulnerabilities]
        assert ids == ["UBUNTU-CVE-2024-0001", "USN-0001-1"]
    assert result.vulnerability_count == 4  # 2 advisories x 2 binary packages
    assert result.unique_cves == 1
    notice = findings["openssl"].vulnerabilities[1]
    assert (notice.severity, notice.severity_source, notice.base_score) == (
        "HIGH",
        "inherited",
        8.0,
    )


# ---------------------------------------------------------------- v0.2: base scores


def test_base_score_follows_severity_source() -> None:
    distro = normalize_vulnerability(
        {
            "id": "UBUNTU-CVE-2024-0005",
            "severity": [
                {"type": "Ubuntu", "score": "medium"},
                {"type": "CVSS_V3", "score": CRITICAL_VECTOR},
            ],
        }
    )
    assert (distro.severity, distro.severity_source, distro.base_score, distro.cvss_score) == (
        "MEDIUM",
        "distro",
        5.5,
        9.8,
    )
    cvss = normalize_vulnerability(
        {"id": "GENERIC-1", "severity": [{"type": "CVSS_V3", "score": CRITICAL_VECTOR}]}
    )
    assert (cvss.severity, cvss.severity_source, cvss.base_score) == ("CRITICAL", "cvss", 9.8)
    unrated = normalize_vulnerability({"id": "DSA-0001-1"})
    assert (unrated.severity, unrated.severity_source, unrated.base_score) == (
        "UNKNOWN",
        "none",
        5.5,
    )
    assert extract_severity_details({"database_specific": {"severity": "HIGH"}}) == (
        "HIGH",
        "database",
        None,
    )


def test_package_base_score_ignores_unrated_when_rated_exist() -> None:
    def finding(*vulns: Vulnerability) -> PackageFinding:
        return PackageFinding("pkg", "1.0", "pkg", "1.0", vulns)

    assert finding(Vulnerability("A", "LOW"), Vulnerability("B")).base_score == 2.0
    assert finding(Vulnerability("B")).base_score == BAND_MIDPOINT["UNKNOWN"] == 5.5
    mixed = finding(
        Vulnerability("A", "HIGH"),
        Vulnerability("C", "CRITICAL", severity_source="cvss", score=9.1),
    )
    assert (mixed.base_score, mixed.max_severity) == (9.1, "CRITICAL")


def test_trim_record_preserves_normalisation() -> None:
    record = {
        "id": "DEBIAN-CVE-2024-0003",
        "modified": "2024-03-01T00:00:00Z",
        "aliases": ["CVE-2024-0003"],
        "details": "Line one.\n" + "x" * 2000,
        "affected": [
            {
                "package": {"name": "foo", "ecosystem": "Debian:12"},
                "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}],
                "versions": ["1.0-1", "1.2-3"],
                "ecosystem_specific": {"urgency": "medium", "binaries": ["libfoo1"]},
            }
        ],
    }
    slim = trim_record(record)
    assert slim["affected"] == [{"ecosystem_specific": {"urgency": "medium"}}]
    assert len(slim["details"]) == 500
    assert normalize_vulnerability(slim) == normalize_vulnerability(record)


def test_cache_migrates_v01_schema(tmp_path: Path) -> None:
    import sqlite3

    db = tmp_path / "osv.db"
    conn = sqlite3.connect(db)
    conn.executescript(
        """
        CREATE TABLE package_cache (
            ecosystem TEXT NOT NULL, package TEXT NOT NULL, version TEXT NOT NULL,
            vuln_ids TEXT NOT NULL, fetched_at REAL NOT NULL,
            PRIMARY KEY (ecosystem, package, version));
        CREATE TABLE vuln_cache (
            id TEXT PRIMARY KEY, modified TEXT NOT NULL, payload TEXT NOT NULL,
            fetched_at REAL NOT NULL);
        INSERT INTO package_cache VALUES ('Debian:12', 'openssl', '3.0.11-1', '["DSA-1"]', 1.0);
        INSERT INTO vuln_cache VALUES ('DSA-1', '', '{}', 1.0);
        """
    )
    conn.commit()
    conn.close()
    with LocalOSVCache(db, clock=lambda: 2.0) as cache:
        assert cache.get_package("Debian:12", "openssl", "3.0.11-1") == ["DSA-1"]
        tables = {
            row[0]
            for row in cache._conn.execute("SELECT name FROM sqlite_master WHERE type='table'")
        }
        assert "vuln_cache" not in tables
        assert "vuln_records" in tables
        assert cache.stats()["schema_version"] == 3


# ---------------------------------------------------------------- v0.3: rpm / apk / multi-ecosystem

from deb_sec_audit.cve_scanner import (  # noqa: E402
    RPM_QUERYFORMAT,
    default_cache_path,
    parse_apk_installed,
    parse_rpm_output,
    source_rpm_name,
)

# %{NAME}\t%{EPOCHNUM}\t%{VERSION}\t%{RELEASE}\t%{ARCH}\t%{SOURCERPM}
RPM_OUT = (
    "openssl-libs\t1\t3.0.7\t25.el9_3\tx86_64\topenssl-3.0.7-25.el9_3.src.rpm\n"
    "openssl\t1\t3.0.7\t25.el9_3\tx86_64\topenssl-3.0.7-25.el9_3.src.rpm\n"
    "bash\t0\t5.1.8\t9.el9\tx86_64\tbash-5.1.8-9.el9.src.rpm\n"
    "kernel-core\t0\t5.14.0\t427.13.1.el9_4\tx86_64\tkernel-5.14.0-427.13.1.el9_4.src.rpm\n"
    "kernel-core\t0\t5.14.0\t503.11.1.el9_5\tx86_64\tkernel-5.14.0-503.11.1.el9_5.src.rpm\n"
    "gpg-pubkey\t0\tfd431d51\t4ae0493b\t(none)\t(none)\n"
    "short line\n"
)

APK_DB = """\
C:Q1abc=
P:musl
V:1.2.5-r9
A:x86_64
o:musl

P:libcrypto3
V:3.3.2-r4
A:x86_64
o:openssl

P:busybox-binsh
V:1.37.0-r12
o:busybox
"""


def test_rpm_queryformat_columns() -> None:
    assert RPM_QUERYFORMAT.count("\\t") == 5  # literal \t escapes, expanded by rpm itself
    assert RPM_QUERYFORMAT.startswith("%{NAME}") and "%{SOURCERPM}" in RPM_QUERYFORMAT


def test_source_rpm_name() -> None:
    assert source_rpm_name("openssl-3.0.7-25.el9_3.src.rpm") == "openssl"
    assert source_rpm_name("python3.11-3.11.7-1.el9.src.rpm") == "python3.11"
    assert source_rpm_name("(none)") == ""


def test_parse_rpm_output_keeps_epoch_and_all_kernels() -> None:
    pkgs = parse_rpm_output(RPM_OUT)
    by = {(p.name, p.version): p for p in pkgs}
    libs = by[("openssl-libs", "1:3.0.7-25.el9_3")]
    assert (libs.osv_name, libs.osv_version, libs.resolution) == (
        "openssl",
        "1:3.0.7-25.el9_3",
        "source",
    )
    assert ("bash", "5.1.8-9.el9") in by  # epoch 0 -> no prefix
    kernels = [p for p in pkgs if p.name == "kernel-core"]
    assert len(kernels) == 2 and {k.osv_name for k in kernels} == {"kernel"}
    assert not any(p.name == "gpg-pubkey" for p in pkgs)


def test_parse_apk_installed_uses_origin() -> None:
    pkgs = {p.name: p for p in parse_apk_installed(APK_DB)}
    assert pkgs["libcrypto3"].osv_name == "openssl"
    assert pkgs["libcrypto3"].osv_version == "3.3.2-r4"
    assert pkgs["busybox-binsh"].osv_name == "busybox"
    assert len(pkgs) == 3


def test_list_installed_packages_per_manager(tmp_path: Path) -> None:
    rpm = list_installed_packages(FakeRunner({("rpm", "-qa"): ok(RPM_OUT)}), manager="rpm")
    assert rpm is not None and len(rpm) == 5
    db = tmp_path / "installed"
    db.write_text(APK_DB, encoding="utf-8")
    apk = list_installed_packages(FakeRunner({}), manager="apk", apk_db=db)
    assert apk is not None and len(apk) == 3
    assert list_installed_packages(FakeRunner({}), manager="apk", apk_db=tmp_path / "x") is None
    assert list_installed_packages(FakeRunner({}), manager="pacman") is None


def test_scan_unions_advisories_across_ecosystems(tmp_path: Path) -> None:
    baseos, appstream = (
        "Red Hat:enterprise_linux:9::baseos",
        "Red Hat:enterprise_linux:9::appstream",
    )
    seen: list[tuple[str, str]] = []
    records = {
        "RHSA-2024:0001": {"id": "RHSA-2024:0001", "modified": "m", "upstream": ["CVE-2024-0001"],
                           "severity": [{"type": "CVSS_V3", "score": CRITICAL_VECTOR}]},
        "RHSA-2024:0002": {"id": "RHSA-2024:0002", "modified": "m", "upstream": ["CVE-2024-0002"]},
    }  # fmt: skip

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/querybatch"):
            results = []
            for q in json.loads(request.content)["queries"]:
                eco, name = q["package"]["ecosystem"], q["package"]["name"]
                seen.append((eco, name))
                vid = {
                    (baseos, "openssl"): "RHSA-2024:0001",
                    (appstream, "openssl"): "RHSA-2024:0002",
                }
                hit = vid.get((eco, name))
                results.append({"vulns": [{"id": hit, "modified": "m"}]} if hit else {})
            return httpx.Response(200, json={"results": results})
        return httpx.Response(200, json=records[request.url.path.rsplit("/", 1)[-1]])

    pkgs = parse_rpm_output(RPM_OUT)
    with LocalOSVCache(tmp_path / "osv.db") as cache:
        result = scan_packages(
            pkgs,
            [baseos, appstream],
            cache,
            client=OSVClient(transport=httpx.MockTransport(handler)),
        )
        assert result.ecosystems == [baseos, appstream]
        assert {e for e, _ in seen} == {baseos, appstream}
        findings = {f.package: f for f in result.findings}
        assert [v.id for v in findings["openssl-libs"].vulnerabilities] == [
            "RHSA-2024:0001",
            "RHSA-2024:0002",
        ]
        # second run: every (ecosystem, source) pair now comes from the cache
        again = scan_packages(pkgs, [baseos, appstream], cache, offline=True)
        assert again.cache_misses == 0 and again.uncached == 0
        assert [f.package for f in again.findings] == [f.package for f in result.findings]


@pytest.mark.parametrize(
    ("platform", "env", "expected_tail"),
    [
        ("linux", {"XDG_CACHE_HOME": "/xdg"}, ("xdg", "deb-sec-audit", "osv.db")),
        ("darwin", {}, ("Library", "Caches", "deb-sec-audit", "osv.db")),
        ("win32", {"LOCALAPPDATA": "C:/Users/u/AppData/Local"},
         ("Local", "deb-sec-audit", "Cache", "osv.db")),
    ],
)  # fmt: skip
def test_default_cache_path_per_os(
    monkeypatch: pytest.MonkeyPatch, platform: str, env: dict[str, str], expected_tail: tuple
) -> None:
    for var in ("DEB_SEC_AUDIT_CACHE_DB", "XDG_CACHE_HOME", "LOCALAPPDATA"):
        monkeypatch.delenv(var, raising=False)
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    assert default_cache_path(platform).parts[-len(expected_tail) :] == expected_tail
    monkeypatch.setenv("DEB_SEC_AUDIT_CACHE_DB", "/custom/osv.db")
    assert default_cache_path(platform) == Path("/custom/osv.db")
