from __future__ import annotations

import re
import sys
from dataclasses import dataclass
from typing import Any

FAMILY_DEBIAN = "debian"
FAMILY_RHEL = "rhel"
FAMILY_SUSE = "suse"
FAMILY_ALPINE = "alpine"
FAMILY_AZURE = "azurelinux"
FAMILY_MAGEIA = "mageia"
FAMILY_OPENEULER = "openeuler"
FAMILY_WOLFI = "wolfi"
FAMILY_ARCH = "arch"
FAMILY_OTHER = "other"
FAMILY_WINDOWS = "windows"
FAMILY_MACOS = "macos"

SUPPORTED_SYSTEMS = frozenset({"linux", "windows", "darwin"})

_FAMILY_BY_ID: dict[str, str] = {
    "debian": FAMILY_DEBIAN,
    "ubuntu": FAMILY_DEBIAN,
    "rhel": FAMILY_RHEL,
    "rocky": FAMILY_RHEL,
    "almalinux": FAMILY_RHEL,
    "centos": FAMILY_RHEL,
    "fedora": FAMILY_RHEL,
    "ol": FAMILY_RHEL,
    "amzn": FAMILY_RHEL,
    "sles": FAMILY_SUSE,
    "sles_sap": FAMILY_SUSE,
    "opensuse-leap": FAMILY_SUSE,
    "opensuse-tumbleweed": FAMILY_SUSE,
    "alpine": FAMILY_ALPINE,
    "azurelinux": FAMILY_AZURE,
    "mariner": FAMILY_AZURE,
    "mageia": FAMILY_MAGEIA,
    "openeuler": FAMILY_OPENEULER,
    "wolfi": FAMILY_WOLFI,
    "chainguard": FAMILY_WOLFI,
    "arch": FAMILY_ARCH,
}

_FAMILY_BY_LIKE: tuple[tuple[str, str], ...] = (
    ("debian", FAMILY_DEBIAN),
    ("ubuntu", FAMILY_DEBIAN),
    ("rhel", FAMILY_RHEL),
    ("fedora", FAMILY_RHEL),
    ("centos", FAMILY_RHEL),
    ("suse", FAMILY_SUSE),
    ("arch", FAMILY_ARCH),
)

PACKAGE_MANAGER: dict[str, str] = {
    FAMILY_DEBIAN: "dpkg",
    FAMILY_RHEL: "rpm",
    FAMILY_SUSE: "rpm",
    FAMILY_AZURE: "rpm",
    FAMILY_MAGEIA: "rpm",
    FAMILY_OPENEULER: "rpm",
    FAMILY_ALPINE: "apk",
    FAMILY_WOLFI: "apk",
    FAMILY_ARCH: "pacman",
    FAMILY_OTHER: "unknown",
}

EXPECTED_MAC: dict[str, str] = {
    FAMILY_DEBIAN: "apparmor",
    FAMILY_SUSE: "apparmor",
    FAMILY_RHEL: "selinux",
    FAMILY_AZURE: "selinux",
    FAMILY_OPENEULER: "selinux",
}

UPDATE_MECHANISM: dict[str, str] = {
    FAMILY_DEBIAN: "apt",
    FAMILY_RHEL: "dnf",
    FAMILY_OPENEULER: "dnf",
    FAMILY_MAGEIA: "dnf",
    FAMILY_SUSE: "zypper",
}


@dataclass(frozen=True)
class Platform:
    system: str
    distro_id: str = ""
    version_id: str = ""
    pretty_name: str = ""
    family: str = FAMILY_OTHER
    ecosystems: tuple[str, ...] = ()

    @property
    def supported(self) -> bool:
        return self.system in SUPPORTED_SYSTEMS

    @property
    def package_manager(self) -> str:
        return PACKAGE_MANAGER.get(self.family, "unknown") if self.system == "linux" else "none"

    @property
    def expected_mac(self) -> str:
        return EXPECTED_MAC.get(self.family, "none")

    @property
    def update_mechanism(self) -> str:
        return UPDATE_MECHANISM.get(self.family, "none")

    @property
    def ecosystem(self) -> str | None:
        return self.ecosystems[0] if self.ecosystems else None

    def to_dict(self) -> dict[str, Any]:
        return {
            "system": self.system,
            "supported": self.supported,
            "distro_id": self.distro_id,
            "version_id": self.version_id,
            "pretty_name": self.pretty_name,
            "family": self.family,
            "package_manager": self.package_manager,
            "expected_mac": self.expected_mac,
            "update_mechanism": self.update_mechanism,
            "ecosystems": list(self.ecosystems),
        }


def current_system(platform: str | None = None) -> str:
    value = platform or sys.platform
    if value.startswith("linux"):
        return "linux"
    if value in {"win32", "cygwin", "msys"}:
        return "windows"
    return value


def detect_family(os_release: dict[str, str]) -> str:
    distro = os_release.get("ID", "").strip().lower()
    if distro in _FAMILY_BY_ID:
        return _FAMILY_BY_ID[distro]
    like = os_release.get("ID_LIKE", "").lower().split()
    for token, family in _FAMILY_BY_LIKE:
        if token in like:
            return family
    return FAMILY_OTHER


def _major(version_id: str) -> str | None:
    major = version_id.split(".", 1)[0]
    return major if major.isdigit() else None


def detect_ecosystems(os_release: dict[str, str]) -> tuple[str, ...]:
    distro = os_release.get("ID", "").strip().lower()
    version_id = os_release.get("VERSION_ID", "").strip()
    major = _major(version_id)

    if distro == "ubuntu" and re.fullmatch(r"\d{2}\.\d{2}", version_id):
        is_lts = "LTS" in os_release.get("VERSION", "") or (
            version_id.endswith(".04") and int(version_id[:2]) % 2 == 0
        )
        return (f"Ubuntu:{version_id}:LTS" if is_lts else f"Ubuntu:{version_id}",)
    if distro == "debian" and major:
        return (f"Debian:{major}",)
    if distro == "rhel" and major:
        base = f"Red Hat:enterprise_linux:{major}"
        return (f"{base}::baseos", f"{base}::appstream")
    if distro == "rocky" and major:
        return (f"Rocky Linux:{major}",)
    if distro == "almalinux" and major:
        return (f"AlmaLinux:{major}",)
    if distro in {"sles", "sles_sap"} and major:
        minor = version_id.split(".")[1] if "." in version_id else "0"
        release = f"{major} SP{minor}" if minor not in {"", "0"} else major
        return (
            f"SUSE:Linux Enterprise Server {release}",
            f"SUSE:Linux Enterprise Module for Basesystem {release}",
            f"SUSE:Linux Enterprise Module for Server Applications {release}",
        )
    if distro == "opensuse-leap" and version_id:
        return (f"openSUSE:Leap {version_id}",)
    if distro == "opensuse-tumbleweed":
        return ("openSUSE:Tumbleweed",)
    if distro == "alpine":
        match = re.match(r"^(\d+)\.(\d+)", version_id)
        return (f"Alpine:v{match.group(1)}.{match.group(2)}",) if match else ()
    if distro in {"azurelinux", "mariner"} and major:
        return (f"Azure Linux:{major}",)
    if distro == "mageia" and major:
        return (f"Mageia:{major}",)
    if distro == "openeuler" and re.fullmatch(r"\d{2}\.\d{2}", version_id):
        match = re.search(r"\((LTS[^)]*)\)", os_release.get("VERSION", ""))
        return (f"openEuler:{version_id}-{match.group(1)}",) if match else ()
    if distro == "wolfi":
        return ("Wolfi",)
    if distro == "chainguard":
        return ("Chainguard",)
    return ()


def detect_platform(os_release: dict[str, str], system: str | None = None) -> Platform:
    name = system or current_system()
    if name == "windows":
        return Platform(
            system=name, distro_id="windows", pretty_name="Windows", family=FAMILY_WINDOWS
        )
    if name == "darwin":
        return Platform(system=name, distro_id="macos", pretty_name="macOS", family=FAMILY_MACOS)
    if name != "linux":
        return Platform(system=name)
    return Platform(
        system="linux",
        distro_id=os_release.get("ID", "").strip().lower(),
        version_id=os_release.get("VERSION_ID", "").strip(),
        pretty_name=os_release.get("PRETTY_NAME", "").strip(),
        family=detect_family(os_release),
        ecosystems=detect_ecosystems(os_release),
    )
