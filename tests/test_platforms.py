"""Platform/distribution detection and OSV ecosystem mapping.

Every ecosystem string asserted here was verified against the live OSV API
(an unknown ecosystem makes OSV reject the whole query batch with HTTP 400).
"""

from __future__ import annotations

import pytest

from deb_sec_audit.platforms import (
    Platform,
    current_system,
    detect_ecosystems,
    detect_family,
    detect_platform,
)


def release(**fields: str) -> dict[str, str]:
    return {key.upper(): value for key, value in fields.items()}


@pytest.mark.parametrize(
    ("os_release", "family", "manager", "ecosystems"),
    [
        (release(id="ubuntu", version_id="24.04", version="24.04.1 LTS (Noble Numbat)"),
         "debian", "dpkg", ("Ubuntu:24.04:LTS",)),
        (release(id="ubuntu", version_id="24.10", version="24.10 (Oracular Oriole)"),
         "debian", "dpkg", ("Ubuntu:24.10",)),
        (release(id="debian", version_id="12"), "debian", "dpkg", ("Debian:12",)),
        (release(id="debian", version_id="13"), "debian", "dpkg", ("Debian:13",)),
        (release(id="rhel", version_id="9.4"), "rhel", "rpm",
         ("Red Hat:enterprise_linux:9::baseos", "Red Hat:enterprise_linux:9::appstream")),
        (release(id="rocky", version_id="9.5"), "rhel", "rpm", ("Rocky Linux:9",)),
        (release(id="almalinux", version_id="8.10"), "rhel", "rpm", ("AlmaLinux:8",)),
        (release(id="centos", version_id="9"), "rhel", "rpm", ()),
        (release(id="fedora", version_id="41"), "rhel", "rpm", ()),
        (release(id="ol", version_id="9.4"), "rhel", "rpm", ()),
        (release(id="sles", version_id="15.6"), "suse", "rpm",
         ("SUSE:Linux Enterprise Server 15 SP6",
          "SUSE:Linux Enterprise Module for Basesystem 15 SP6",
          "SUSE:Linux Enterprise Module for Server Applications 15 SP6")),
        (release(id="sles", version_id="15"), "suse", "rpm",
         ("SUSE:Linux Enterprise Server 15",
          "SUSE:Linux Enterprise Module for Basesystem 15",
          "SUSE:Linux Enterprise Module for Server Applications 15")),
        (release(id="opensuse-leap", version_id="15.6"), "suse", "rpm", ("openSUSE:Leap 15.6",)),
        (release(id="opensuse-tumbleweed", version_id="20261201"), "suse", "rpm",
         ("openSUSE:Tumbleweed",)),
        (release(id="alpine", version_id="3.21.2"), "alpine", "apk", ("Alpine:v3.21",)),
        (release(id="azurelinux", version_id="3.0"), "azurelinux", "rpm", ("Azure Linux:3",)),
        (release(id="mariner", version_id="2.0"), "azurelinux", "rpm", ("Azure Linux:2",)),
        (release(id="mageia", version_id="9"), "mageia", "rpm", ("Mageia:9",)),
        (release(id="openEuler", version_id="22.03", version="22.03 (LTS-SP4)"),
         "openeuler", "rpm", ("openEuler:22.03-LTS-SP4",)),
        (release(id="openEuler", version_id="24.03", version="24.03 (LTS)"),
         "openeuler", "rpm", ("openEuler:24.03-LTS",)),
        (release(id="openEuler", version_id="24.09", version="24.09"), "openeuler", "rpm", ()),
        (release(id="wolfi", version_id="20230201"), "wolfi", "apk", ("Wolfi",)),
        (release(id="linuxmint", id_like="ubuntu debian", version_id="22"), "debian", "dpkg", ()),
        (release(id="arch"), "arch", "pacman", ()),
        (release(id="gentoo"), "other", "unknown", ()),
    ],
)  # fmt: skip
def test_distro_detection(
    os_release: dict[str, str], family: str, manager: str, ecosystems: tuple[str, ...]
) -> None:
    host = detect_platform(os_release, "linux")
    assert host.supported
    assert host.family == family
    assert host.package_manager == manager
    assert host.ecosystems == ecosystems
    assert host.ecosystem == (ecosystems[0] if ecosystems else None)


@pytest.mark.parametrize(
    ("family", "mac", "updates"),
    [
        ("debian", "apparmor", "apt"),
        ("suse", "apparmor", "zypper"),
        ("rhel", "selinux", "dnf"),
        ("openeuler", "selinux", "dnf"),
        ("alpine", "none", "none"),
        ("other", "none", "none"),
    ],
)
def test_family_policy(family: str, mac: str, updates: str) -> None:
    host = Platform(system="linux", family=family)
    assert host.expected_mac == mac
    assert host.update_mechanism == updates


def test_detect_family_uses_id_like() -> None:
    assert detect_family({"ID": "pop", "ID_LIKE": "ubuntu debian"}) == "debian"
    assert detect_family({"ID": "eurolinux", "ID_LIKE": "rhel fedora centos"}) == "rhel"
    assert detect_family({"ID": "unknownos"}) == "other"


@pytest.mark.parametrize(
    ("raw", "expected"),
    [("linux", "linux"), ("win32", "windows"), ("cygwin", "windows"), ("darwin", "darwin")],
)
def test_current_system(raw: str, expected: str) -> None:
    assert current_system(raw) == expected


@pytest.mark.parametrize(
    ("system", "family", "distro"),
    [("windows", "windows", "windows"), ("darwin", "macos", "macos")],
)
def test_windows_and_macos_are_supported_without_osv_data(
    system: str, family: str, distro: str
) -> None:
    host = detect_platform({"ID": "ubuntu", "VERSION_ID": "24.04"}, system)  # ignored off Linux
    assert host.supported
    assert (host.family, host.distro_id) == (family, distro)
    assert host.package_manager == "none"
    assert host.ecosystems == () and host.ecosystem is None
    assert host.to_dict()["supported"] is True


@pytest.mark.parametrize("system", ["freebsd14", "sunos5", "aix"])
def test_other_systems_are_not_supported(system: str) -> None:
    host = detect_platform({}, system)
    assert not host.supported
    assert host.to_dict()["supported"] is False


def test_ecosystem_strings_never_use_unverified_spellings() -> None:
    produced = {
        eco
        for os_release in (
            {"ID": "mariner", "VERSION_ID": "2.0"},
            {"ID": "azurelinux", "VERSION_ID": "3.0"},
            {"ID": "sles", "VERSION_ID": "15.6"},
        )
        for eco in detect_ecosystems(os_release)
    }
    # OSV rejects these spellings with HTTP 400 or returns no data for them.
    assert not {"CBL-Mariner:2.0", "Mariner:2", "Azure Linux:3.0"} & produced
    assert not any(eco.startswith("SUSE:SUSE ") for eco in produced)
