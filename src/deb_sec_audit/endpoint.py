"""Laptop and desktop controls for Linux: disk encryption, Secure Boot, screen lock and
automatic login.

* ``disk.encryption`` and ``boot.secureboot`` protect a machine that can be stolen or
  opened, so they are evaluated on physical laptops and desktops only. Servers, virtual
  machines, containers and WSL report them as ``SKIP``, with the reason.
* ``desktop.screenlock`` and ``login.autologin`` are evaluated wherever a desktop or a
  graphical login manager is installed, virtual machines included.

Everything is read from ``/proc``, ``/sys``, ``/etc`` and the users' own settings
(``gsettings``, ``kscreenlockerrc``). Nothing here needs root, and nothing is changed.
All roots, the user identity and the command runner are injectable for tests.
"""

from __future__ import annotations

import os
import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, replace
from pathlib import Path

from deb_sec_audit._utils import CommandRunner, run_command
from deb_sec_audit.hardening import (
    DEFAULT_LIMITS,
    DEFAULT_PROC,
    DEFAULT_SYS,
    FAIL,
    PASS,
    CheckResult,
    ControlSpec,
    Limits,
)

DEFAULT_ROOT = Path("/")

# --------------------------------------------------------------------------------------
# Form factor
# --------------------------------------------------------------------------------------

LAPTOP = "laptop"
DESKTOP = "desktop"
SERVER = "server"
VM = "virtual machine"
CONTAINER = "container"
WSL = "WSL"
UNKNOWN = "unknown"

#: SMBIOS chassis types (DMI ``chassis_type``), as named by the specification.
CHASSIS_NAMES = {
    1: "Other",
    2: "Unknown",
    3: "Desktop",
    4: "Low Profile Desktop",
    5: "Pizza Box",
    6: "Mini Tower",
    7: "Tower",
    8: "Portable",
    9: "Laptop",
    10: "Notebook",
    11: "Hand Held",
    12: "Docking Station",
    13: "All in One",
    14: "Sub Notebook",
    15: "Space-saving",
    16: "Lunch Box",
    17: "Main Server Chassis",
    18: "Expansion Chassis",
    19: "SubChassis",
    20: "Bus Expansion Chassis",
    21: "Peripheral Chassis",
    22: "RAID Chassis",
    23: "Rack Mount Chassis",
    24: "Sealed-case PC",
    25: "Multi-system chassis",
    26: "Compact PCI",
    27: "Advanced TCA",
    28: "Blade",
    29: "Blade Enclosure",
    30: "Tablet",
    31: "Convertible",
    32: "Detachable",
    33: "IoT Gateway",
    34: "Embedded PC",
    35: "Mini PC",
    36: "Stick PC",
}
LAPTOP_CHASSIS = frozenset({8, 9, 10, 11, 14, 30, 31, 32})
DESKTOP_CHASSIS = frozenset({3, 4, 5, 6, 7, 13, 15, 16, 24, 35, 36})
SERVER_CHASSIS = frozenset({17, 22, 23, 25, 26, 27, 28, 29})
#: DMI vendor/product strings of hypervisors and clouds (searched case-insensitively).
_VM_DMI = re.compile(
    r"QEMU|KVM|VMware|VirtualBox|innotek|Xen|Bochs|Parallels|Amazon EC2|"
    r"Google Compute Engine|OpenStack|BHYVE|Apple Virtualization|"
    r"Microsoft Corporation Virtual Machine",
    re.IGNORECASE,
)
_OVERLAY_FS = frozenset({"overlay", "aufs", "composefs"})


@dataclass(frozen=True)
class FormFactor:
    """What kind of machine this is, and how that was decided."""

    kind: str
    evidence: str

    @property
    def endpoint(self) -> bool:
        """A physical laptop or desktop: the machines disk encryption is for."""
        return self.kind in (LAPTOP, DESKTOP)


def _read(path: Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def _read_bytes(path: Path) -> bytes | None:
    try:
        return path.read_bytes()
    except OSError:
        return None


def _listdir(path: Path) -> list[str]:
    try:
        return sorted(os.listdir(path))
    except OSError:
        return []


def _under(root: Path, absolute: str) -> Path:
    """``absolute`` (a path on the audited system) inside the audit ``root``."""
    return root / absolute.lstrip("/")


def _chassis_type(sys_root: Path) -> int | None:
    text = (_read(sys_root / "class/dmi/id/chassis_type") or "").strip()
    return int(text) if text.isdigit() else None


def _system_battery(sys_root: Path) -> str | None:
    """Name of a battery that powers the system (not a mouse or a headset)."""
    supplies = sys_root / "class/power_supply"
    for name in _listdir(supplies):
        kind = (_read(supplies / name / "type") or "").strip()
        scope = (_read(supplies / name / "scope") or "").strip()
        if kind == "Battery" and scope != "Device":
            return name
    return None


def _container_marker(root: Path, proc_root: Path, mounts: Sequence[MountEntry]) -> str | None:
    for marker in (".dockerenv", "run/.containerenv"):
        if (root / marker).exists():
            return f"/{marker} exists"
    environ = _read_bytes(proc_root / "1/environ") or b""
    match = re.search(rb"(?:^|\x00)container=([^\x00]*)", environ)
    if match:
        return f"PID 1 environment: container={match.group(1).decode(errors='replace')}"
    top = root_mount(mounts)
    # A container's lower layers are host paths it cannot see. On overlayroot, Raspberry
    # Pi OS's overlay file system or a live session they are visible.
    if (
        top is not None
        and top.fstype in _OVERLAY_FS
        and not any(_under(root, lower).exists() for lower in _lower_dirs(top))
    ):
        return f"/ is an {top.fstype} filesystem"
    return None


def _hypervisor(proc_root: Path, sys_root: Path) -> str | None:
    for line in (_read(proc_root / "cpuinfo") or "").splitlines():
        if line.startswith("flags") and " hypervisor" in f" {line.split(':', 1)[-1]}":
            return "the CPU reports a hypervisor (/proc/cpuinfo)"
    dmi = sys_root / "class/dmi/id"
    vendor = " ".join(
        (_read(dmi / name) or "").strip() for name in ("sys_vendor", "product_name")
    ).strip()
    if vendor and _VM_DMI.search(vendor):
        return f"DMI: {vendor}"
    return None


def detect_form_factor(
    root: Path = DEFAULT_ROOT,
    proc_root: Path = DEFAULT_PROC,
    sys_root: Path = DEFAULT_SYS,
    mounts: Sequence[MountEntry] | None = None,
) -> FormFactor:
    """Laptop, desktop, server, virtual machine, container, WSL or unknown."""
    if mounts is None:
        mounts = read_mountinfo(proc_root)
    marker = _container_marker(root, proc_root, mounts)
    if marker:
        return FormFactor(CONTAINER, marker)
    osrelease = (_read(proc_root / "sys/kernel/osrelease") or "").strip()
    if re.search(r"microsoft|wsl", osrelease, re.IGNORECASE):
        return FormFactor(WSL, f"kernel {osrelease}")
    hypervisor = _hypervisor(proc_root, sys_root)
    if hypervisor:
        return FormFactor(VM, hypervisor)
    chassis = _chassis_type(sys_root)
    chassis_text = f"DMI chassis type {chassis} ({CHASSIS_NAMES.get(chassis, 'unlisted')})"
    if chassis in SERVER_CHASSIS:
        return FormFactor(SERVER, chassis_text)
    if chassis in LAPTOP_CHASSIS:
        return FormFactor(LAPTOP, chassis_text)
    if chassis in DESKTOP_CHASSIS:
        return FormFactor(DESKTOP, chassis_text)
    battery = _system_battery(sys_root)
    if battery:  # firmware that does not name its chassis, as on many ARM laptops
        return FormFactor(LAPTOP, f"system battery {battery}")
    if chassis is None:
        return FormFactor(UNKNOWN, "no DMI chassis type and no system battery")
    return FormFactor(UNKNOWN, f"{chassis_text} and no system battery")


def _not_endpoint(form: FormFactor, on_windows: str) -> str:
    """Why a laptop control is skipped; ``on_windows`` names what covers it under WSL."""
    if form.kind == WSL:
        return f"WSL ({form.evidence}): {on_windows}"
    if form.kind == VM:
        return f"virtual machine ({form.evidence}): the host's own protection applies"
    if form.kind == UNKNOWN:
        return f"not identified as a laptop or desktop: {form.evidence}"
    return f"{form.kind} ({form.evidence}): for laptops and desktops"


# --------------------------------------------------------------------------------------
# Mounts and block devices
# --------------------------------------------------------------------------------------


@dataclass(frozen=True)
class MountEntry:
    """One line of ``/proc/self/mountinfo``."""

    mount_point: str
    fstype: str
    source: str
    device: str  # major:minor
    options: str = ""  # per-superblock options, e.g. an overlay's lowerdir=


def _unescape(value: str) -> str:
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), value)


def parse_mountinfo(text: str) -> list[MountEntry]:
    entries: list[MountEntry] = []
    for line in text.splitlines():
        head, sep, tail = line.partition(" - ")
        fields, rest = head.split(), tail.split()
        if not sep or len(fields) < 5 or len(rest) < 2:
            continue
        options = rest[2] if len(rest) > 2 else ""
        entries.append(
            MountEntry(_unescape(fields[4]), rest[0], _unescape(rest[1]), fields[2], options)
        )
    return entries


def _lower_dirs(mount: MountEntry) -> list[str]:
    """The ``lowerdir=`` layers of an overlay mount, as absolute paths."""
    for option in mount.options.split(","):
        if option.startswith("lowerdir="):
            layers = _unescape(option.removeprefix("lowerdir=")).split(":")
            return [layer.rstrip("/") or "/" for layer in layers if layer.startswith("/")]
    return []


def read_mountinfo(proc_root: Path = DEFAULT_PROC) -> list[MountEntry]:
    return parse_mountinfo(_read(proc_root / "self/mountinfo") or "")


def find_mount(mounts: Sequence[MountEntry], mount_point: str) -> MountEntry | None:
    """The mount visible at ``mount_point`` (the last one mounted there)."""
    found = [m for m in mounts if m.mount_point == mount_point]
    return found[-1] if found else None


def root_mount(mounts: Sequence[MountEntry]) -> MountEntry | None:
    """``/``; for an overlay ``/``, the filesystem that holds its data: ``/sysroot`` on
    image-based systems (OSTree, composefs), or the lower layer on overlayroot."""
    top = find_mount(mounts, "/")
    if top is None or top.fstype not in _OVERLAY_FS:
        return top
    sysroot = find_mount(mounts, "/sysroot")
    if sysroot is not None:
        return sysroot
    lowers = (find_mount(mounts, lower) for lower in _lower_dirs(top))
    return next((m for m in lowers if m is not None and m.fstype not in _OVERLAY_FS), top)


def _containing_mount(mounts: Sequence[MountEntry], path: str) -> MountEntry | None:
    best: MountEntry | None = None
    for mount in mounts:
        prefix = mount.mount_point.rstrip("/") + "/"
        if (path == mount.mount_point or path.startswith(prefix)) and (
            best is None or len(mount.mount_point) >= len(best.mount_point)
        ):
            best = mount
    return best


class BlockDevices:
    """``/sys/class/block``: device-mapper names, encryption layers and their slaves."""

    #: dm-crypt UUID prefixes that are integrity or verity layers, not encryption.
    _NOT_ENCRYPTION = frozenset({"VERITY", "INTEGRITY", "SUBDEV"})

    def __init__(self, sys_root: Path = DEFAULT_SYS) -> None:
        self.base = sys_root / "class/block"
        self.names = _listdir(self.base)
        self._by_number = {
            (_read(self.base / name / "dev") or "").strip(): name for name in self.names
        }

    def by_number(self, major_minor: str) -> str | None:
        return self._by_number.get(major_minor)

    def by_path(self, path: str) -> str | None:
        """``/dev/mapper/NAME``, ``/dev/dm-N`` or ``/dev/sdXN`` -> kernel name."""
        if path.startswith("/dev/mapper/"):
            wanted = path.removeprefix("/dev/mapper/")
            return next((n for n in self.names if self.dm_name(n) == wanted), None)
        name = path.rsplit("/", 1)[-1]
        return name if path.startswith("/dev/") and name in self.names else None

    def dm_name(self, name: str) -> str:
        return (_read(self.base / name / "dm/name") or "").strip()

    def _uuid(self, name: str) -> str:
        return (_read(self.base / name / "dm/uuid") or "").strip()

    def crypt_kind(self, name: str) -> str | None:
        """``LUKS2``, ``LUKS1``, ``PLAIN``, ``BITLK``... for a dm-crypt device."""
        match = re.match(r"CRYPT-([A-Z0-9]+)-", self._uuid(name))
        if match and match.group(1) not in self._NOT_ENCRYPTION:
            return match.group(1)
        return None

    def _label(self, name: str) -> str:
        uuid = self._uuid(name)
        kind = self.crypt_kind(name)
        if kind:
            return f"{name} [{kind}]"
        for prefix, label in (("LVM-", "LVM"), ("mpath-", "multipath"), ("CRYPT-", "dm")):
            if uuid.startswith(prefix):
                return f"{name} [{label}]"
        return name

    def encryption(self, name: str, depth: int = 0) -> tuple[str | None, str]:
        """(encryption kind or ``None``, the device chain that decided it)."""
        kind = self.crypt_kind(name)
        label = self._label(name)
        slaves = _listdir(self.base / name / "slaves")
        if kind or not slaves or depth >= 8:
            return kind, label
        below = [self.encryption(slave, depth + 1) for slave in slaves]
        plain = next((chain for k, chain in below if k is None), None)
        if plain is not None:  # a single unencrypted member exposes the data
            return None, f"{label} → {plain}"
        return below[0][0], f"{label} → " + " + ".join(chain for _, chain in below)


@dataclass(frozen=True)
class Encryption:
    """Encryption of one mount or swap area."""

    what: str  # "/", "/home", "swap /dev/dm-2"
    kind: str | None  # "LUKS2", "ZFS aes-256-gcm", "zram"... None: not encrypted
    chain: str  # how it was decided
    unknown: str = ""  # set when it could not be decided

    @property
    def encrypted(self) -> bool:
        return self.kind is not None


def mount_encryption(
    mount: MountEntry, devices: BlockDevices, runner: CommandRunner = run_command
) -> Encryption:
    """Is the filesystem of ``mount`` on an encrypted device?"""
    what = mount.mount_point
    if mount.fstype == "zfs":
        return _zfs_encryption(what, mount.source, devices, runner)
    name = devices.by_number(mount.device) or devices.by_path(mount.source)
    if name is None:
        return Encryption(
            what, None, "", f"{mount.source} ({mount.fstype}) is not a local block device"
        )
    kind, chain = devices.encryption(name)
    return Encryption(what, kind, f"{what} on {chain}")


def _zfs_encryption(
    what: str, dataset: str, devices: BlockDevices, runner: CommandRunner
) -> Encryption:
    """ZFS native encryption of ``dataset``; without it, whether every device of its pool
    is encrypted (ZFS on LUKS)."""
    result = runner(["zfs", "get", "-H", "-o", "value", "encryption", dataset])
    if result is None or not result.ok or not result.stdout.strip():
        return Encryption(what, None, "", f"zfs get encryption {dataset} failed")
    value = result.stdout.strip().splitlines()[0]
    native = f"zfs get encryption {dataset}: {value}"
    if value not in ("off", "-"):
        return Encryption(what, f"ZFS {value}", native)
    pool = dataset.split("/", 1)[0]
    listing = runner(["zpool", "list", "-v", "-H", "-P", "-L", pool])
    if listing is None or not listing.ok:
        return Encryption(what, None, "", f"{native}; zpool list {pool} failed")
    paths = [
        field.strip()
        for line in listing.stdout.splitlines()
        for field in line.split("\t")
        if field.strip().startswith("/dev/")
    ]
    names = [devices.by_path(path) for path in paths]
    if not paths or None in names:
        return Encryption(what, None, "", f"{native}; devices of pool {pool} not found")
    below = [devices.encryption(name) for name in names if name is not None]
    chain = f"{what} on ZFS pool {pool} ({native}) → " + " + ".join(c for _, c in below)
    plain = [c for kind, c in below if kind is None]
    return Encryption(what, None if plain else below[0][0], chain)


def swap_encryption(
    proc_root: Path,
    mounts: Sequence[MountEntry],
    devices: BlockDevices,
    runner: CommandRunner = run_command,
) -> list[Encryption]:
    """Each active swap area from ``/proc/swaps``."""
    found: list[Encryption] = []
    for line in (_read(proc_root / "swaps") or "").splitlines()[1:]:
        fields = line.split()
        if len(fields) < 2:
            continue
        path, kind = _unescape(fields[0]), fields[1]
        what = f"swap {path}"
        if path.startswith("/dev/zram"):
            found.append(Encryption(what, "zram", f"{what} is compressed RAM"))
            continue
        if kind == "file":
            holder = _containing_mount(mounts, path)
            if holder is None:
                found.append(Encryption(what, None, "", "no mount holds the swap file"))
                continue
            inner = mount_encryption(holder, devices, runner)
            found.append(replace(inner, what=what, chain=f"{what} in {inner.chain}"))
            continue
        name = devices.by_path(path)
        if name is None:
            found.append(Encryption(what, None, "", f"{path} not found in /sys/class/block"))
            continue
        crypt, chain = devices.encryption(name)
        found.append(Encryption(what, crypt, f"{what} on {chain}"))
    return found


# --------------------------------------------------------------------------------------
# disk.encryption
# --------------------------------------------------------------------------------------

DISK_ENCRYPTION = ControlSpec(
    "disk.encryption",
    "encryption",
    "Disk encryption (root, /home, /var and swap)",
    "on (LUKS / dm-crypt or ZFS native encryption)",
    "HIGH",
    "/proc/self/mountinfo",
    "Back up, then reinstall with the installer's full-disk encryption (LUKS), or "
    "encrypt in place offline with cryptsetup reencrypt --encrypt (cryptsetup-reencrypt(8)). "
    "Put swap on an encrypted volume or use zram.",
)
#: Data-holding mount points checked besides / when they are separate filesystems.
DATA_MOUNTS = ("/home", "/var")


def check_disk_encryption(
    form: FormFactor,
    mounts: Sequence[MountEntry],
    proc_root: Path = DEFAULT_PROC,
    sys_root: Path = DEFAULT_SYS,
    runner: CommandRunner = run_command,
) -> CheckResult:
    severity = "HIGH" if form.kind == LAPTOP else "MEDIUM"
    if not form.endpoint:
        return DISK_ENCRYPTION.skip(
            _not_endpoint(form, "the disk is a Windows file; BitLocker on Windows covers it")
        )
    top = root_mount(mounts)
    if top is None:
        return DISK_ENCRYPTION.skip("/ not found in /proc/self/mountinfo")
    devices = BlockDevices(sys_root)
    root_state = mount_encryption(replace(top, mount_point="/"), devices, runner)
    if root_state.unknown:
        return DISK_ENCRYPTION.skip(f"/: {root_state.unknown}")
    areas = [root_state]
    for point in DATA_MOUNTS:
        mount = find_mount(mounts, point)
        if mount is not None and mount.device != top.device:
            state = mount_encryption(mount, devices, runner)
            if not state.unknown:  # network or virtual filesystems are out of scope
                areas.append(state)
    areas += swap_encryption(proc_root, mounts, devices, runner)
    decided = [a for a in areas if not a.unknown]
    plain = [a for a in decided if not a.encrypted]
    evidence = "; ".join(a.chain for a in decided)
    undecided = [f"{a.what} ({a.unknown})" for a in areas if a.unknown]
    if undecided:
        evidence += "; not decided: " + ", ".join(undecided)
    if plain:
        actual = "not encrypted: " + ", ".join(a.what for a in plain)
        return DISK_ENCRYPTION.result(FAIL, actual, evidence, severity=severity)
    actual = "on: " + ", ".join(f"{a.what} ({a.kind})" for a in decided)
    return DISK_ENCRYPTION.result(PASS, actual, evidence, severity=severity)


# --------------------------------------------------------------------------------------
# boot.secureboot
# --------------------------------------------------------------------------------------

EFI_GLOBAL = "8be4df61-93ca-11d2-aa0d-00e098032b8c"
SECURE_BOOT = ControlSpec(
    "boot.secureboot",
    "integrity",
    "UEFI Secure Boot enabled",
    "on",
    "MEDIUM",
    f"/sys/firmware/efi/efivars/SecureBoot-{EFI_GLOBAL}",
    "Turn on Secure Boot in the UEFI firmware settings. Distributions boot through a "
    "signed shim; third-party kernel modules (NVIDIA, ZFS DKMS) must be signed with an "
    "enrolled Machine Owner Key (mokutil --import).",
)


def _efi_flag(efivars: Path, name: str) -> int | None:
    """Value of a one-byte global EFI variable (efivarfs: 4 attribute bytes, then data)."""
    data = _read_bytes(efivars / f"{name}-{EFI_GLOBAL}")
    return data[4] if data is not None and len(data) >= 5 else None


def check_secure_boot(form: FormFactor, sys_root: Path = DEFAULT_SYS) -> CheckResult:
    if not form.endpoint:
        return SECURE_BOOT.skip(
            _not_endpoint(form, "Windows starts the computer; its Secure Boot is win.secureboot")
        )
    efi = sys_root / "firmware/efi"
    if not efi.is_dir():
        return SECURE_BOOT.result(
            FAIL, "off (legacy BIOS boot)", "/sys/firmware/efi absent: booted without UEFI"
        )
    efivars = efi / "efivars"
    if not _listdir(efivars):
        return SECURE_BOOT.skip("efivarfs is not mounted at /sys/firmware/efi/efivars")
    evidence = f"efivars SecureBoot-{EFI_GLOBAL}"
    state = _efi_flag(efivars, "SecureBoot")
    if state is None:
        return SECURE_BOOT.result(FAIL, "off (no SecureBoot variable)", evidence)
    if _efi_flag(efivars, "SetupMode") == 1:
        return SECURE_BOOT.result(FAIL, "off (setup mode: no platform key enrolled)", evidence)
    return SECURE_BOOT.result(PASS if state == 1 else FAIL, "on" if state == 1 else "off", evidence)


# --------------------------------------------------------------------------------------
# Users and config files
# --------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Identity:
    """Who runs the audit: decides whose desktop settings are read."""

    uid: int | None  # None where there are no POSIX ids (tests on Windows)
    user: str | None
    sudo_user: str | None

    @classmethod
    def current(cls) -> Identity:
        geteuid = getattr(os, "geteuid", None)
        return cls(
            geteuid() if geteuid else None,
            os.environ.get("USER") or os.environ.get("LOGNAME"),
            os.environ.get("SUDO_USER"),
        )


@dataclass(frozen=True)
class DesktopUser:
    name: str
    uid: int
    home: str
    is_self: bool  # the auditing user: settings are read without switching user


def _passwd(root: Path) -> list[tuple[str, int, str, str]]:
    users = []
    for line in (_read(root / "etc/passwd") or "").splitlines():
        parts = line.split(":")
        if len(parts) >= 7 and parts[2].isdigit():
            users.append((parts[0], int(parts[2]), parts[5], parts[6]))
    return users


def _login_defs(root: Path) -> tuple[int, int]:
    values = {"UID_MIN": 1000, "UID_MAX": 60000}
    for line in (_read(root / "etc/login.defs") or "").splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0] in values and parts[1].isdigit():
            values[parts[0]] = int(parts[1])
    return values["UID_MIN"], values["UID_MAX"]


def _nss_account(root: Path, key: str | int) -> tuple[str, int, str] | None:
    """An account (by name or uid) from the system's user database, which also covers
    LDAP, SSSD and systemd-homed users missing from ``/etc/passwd``. Only when auditing
    the running system."""
    if root != DEFAULT_ROOT:
        return None
    try:
        import pwd  # POSIX only

        entry = pwd.getpwnam(key) if isinstance(key, str) else pwd.getpwuid(key)
    except (ImportError, KeyError, OverflowError):
        return None
    return entry.pw_name, entry.pw_uid, entry.pw_dir


def desktop_users(root: Path, identity: Identity) -> list[DesktopUser]:
    """The person at this desktop: the sudo caller, the auditing user, or (run as root
    with no caller, e.g. by the daily job) every login account with a home directory."""
    users = _passwd(root)
    if identity.uid == 0:
        if identity.sudo_user and identity.sudo_user != "root":
            caller = [(n, u, h) for n, u, h, _ in users if n == identity.sudo_user]
            account = caller[0] if caller else _nss_account(root, identity.sudo_user)
            return [DesktopUser(*account, False)] if account else []
        low, high = _login_defs(root)
        return [
            DesktopUser(n, u, h, False)
            for n, u, h, shell in users
            if low <= u <= high
            and not shell.endswith(("/nologin", "/false"))
            and _under(root, h).is_dir()
        ]
    match = [u for u in users if u[1] == identity.uid] or [
        u for u in users if u[0] == identity.user
    ]
    if match:
        name, uid, home, _ = match[0]
        return [DesktopUser(name, uid, home, True)]
    account = _nss_account(root, identity.uid) if identity.uid is not None else None
    if account:
        return [DesktopUser(*account, True)]
    if identity.user:
        return [DesktopUser(identity.user, identity.uid or -1, f"/home/{identity.user}", True)]
    return []


@dataclass(frozen=True)
class IniEntry:
    section: str
    key: str
    value: str
    path: str
    line: int
    immutable: bool = False  # KDE kiosk ``[$i]``


def parse_ini(text: str, path: str = "") -> list[IniEntry]:
    """Keyfile / INI entries in file order (``#`` and ``;`` comments, KDE ``[$i]``)."""
    entries: list[IniEntry] = []
    section, section_locked = "", False
    file_locked = False
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line[0] in "#;":
            continue
        if line == "[$i]" and not section:
            file_locked = True
            continue
        if line.startswith("["):
            match = re.match(r"\[([^\]]*)\](\[\$i\])?", line)
            section = match.group(1).strip() if match else ""
            section_locked = bool(match and match.group(2))
            continue
        key, sep, value = line.partition("=")
        if not sep:
            continue
        key = key.strip()
        locked = key.endswith("[$i]")
        key = key.removesuffix("[$i]").strip()
        entries.append(
            IniEntry(
                section,
                key,
                value.strip(),
                path,
                number,
                locked or section_locked or file_locked,
            )
        )
    return entries


def _ini_files(root: Path, paths: Iterable[str]) -> list[IniEntry]:
    entries: list[IniEntry] = []
    for path in paths:
        text = _read(_under(root, path))
        if text is not None:
            entries += parse_ini(text, path)
    return entries


def _conf_d(root: Path, directory: str) -> list[str]:
    return [
        f"{directory}/{name}"
        for name in _listdir(_under(root, directory))
        if name.endswith(".conf")
    ]


def _truthy(value: str) -> bool:
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _installed(root: Path, *paths: str) -> bool:
    return any(_under(root, p).exists() for p in paths)


# --------------------------------------------------------------------------------------
# desktop.screenlock
# --------------------------------------------------------------------------------------

SCREEN_LOCK = ControlSpec(
    "desktop.screenlock",
    "session",
    "Desktop locks when idle",
    "",  # set from the limits
    "MEDIUM",
)


@dataclass(frozen=True)
class GSettingsDesktop:
    """A desktop whose lock settings live in GSettings (GNOME and its relatives)."""

    name: str
    binaries: tuple[str, ...]
    screensaver: str
    session: str
    lockdown: str
    #: Seconds per unit of ``idle-delay`` and ``lock-delay`` (MATE counts minutes).
    unit: int
    fix: str


GSETTINGS_DESKTOPS = (
    GSettingsDesktop(
        "GNOME",
        ("/usr/bin/gnome-shell",),
        "org.gnome.desktop.screensaver",
        "org.gnome.desktop.session",
        "org.gnome.desktop.lockdown",
        1,
        "As the desktop user: gsettings set org.gnome.desktop.screensaver lock-enabled true; "
        "gsettings set org.gnome.desktop.session idle-delay 300; "
        "gsettings set org.gnome.desktop.screensaver lock-delay 0 "
        "(Settings > Privacy & Security > Screen Lock)",
    ),
    GSettingsDesktop(
        "Cinnamon",
        ("/usr/bin/cinnamon",),
        "org.cinnamon.desktop.screensaver",
        "org.cinnamon.desktop.session",
        "org.cinnamon.desktop.lockdown",
        1,
        "As the desktop user: gsettings set org.cinnamon.desktop.screensaver lock-enabled true; "
        "gsettings set org.cinnamon.desktop.session idle-delay 300; "
        "gsettings set org.cinnamon.desktop.screensaver lock-delay 0 "
        "(System Settings > Screensaver)",
    ),
    GSettingsDesktop(
        "MATE",
        ("/usr/bin/mate-session",),
        "org.mate.screensaver",
        "org.mate.session",
        "org.mate.lockdown",
        60,
        "As the desktop user: gsettings set org.mate.screensaver lock-enabled true; "
        "gsettings set org.mate.session idle-delay 5; "
        "gsettings set org.mate.screensaver lock-delay 0 (minutes; Control Center > Screensaver)",
    ),
)
KDE_BINARIES = ("/usr/bin/plasmashell",)
KDE_FIX = (
    "System Settings > Screen Locking: lock automatically after 5 minutes, and allow "
    "unlocking without a password for 5 seconds at most ([Daemon] Autolock=true, Timeout=5, "
    "LockGrace=5 in ~/.config/kscreenlockerrc)"
)
#: Desktops whose screen lock this version does not read.
OTHER_DESKTOPS = {
    "Xfce": "/usr/bin/xfce4-session",
    "LXQt": "/usr/bin/lxqt-session",
    "LXDE": "/usr/bin/lxsession",
    "Budgie": "/usr/bin/budgie-desktop",
    "COSMIC": "/usr/bin/cosmic-session",
    "Enlightenment": "/usr/bin/enlightenment",
}


@dataclass(frozen=True)
class LockState:
    """One desktop's screen lock for one user."""

    desktop: str
    user: str
    ok: bool | None  # None: could not be read
    text: str
    evidence: str
    fix: str = ""


def _duration(seconds: float) -> str:
    if seconds and seconds % 60 == 0:
        return f"{int(seconds // 60)} min"
    return f"{seconds:g} s"


def _judge(
    *,
    enabled: bool,
    idle: float,
    lock_delay: float,
    limits: Limits,
    off_reason: str = "",
) -> tuple[bool, str]:
    if not enabled:
        return False, f"lock off ({off_reason})" if off_reason else "lock off"
    if idle <= 0:
        return False, "never locks when idle"
    text = f"locks after {_duration(idle)} idle"
    if lock_delay:
        text += f" + {_duration(lock_delay)}"
    ok = idle <= limits.screen_idle_max_seconds and lock_delay <= limits.screen_lock_max_delay
    return ok, text


def _gsettings_get(runner: CommandRunner, user: DesktopUser, schema: str, key: str) -> str | None:
    args = ["gsettings", "get", schema, key]
    if not user.is_self:  # root reads the user's own dconf database as that user
        switch = ["runuser", "-u", user.name, "--", "env", "-u", "XDG_CONFIG_HOME"]
        args = [*switch, f"HOME={user.home}", *args]
    result = runner(args)
    if result is None or not result.ok:
        return None
    value = result.stdout.strip()
    return value.split(" ", 1)[1] if value.startswith(("uint32 ", "int32 ")) else value


def gsettings_lock(
    desktop: GSettingsDesktop,
    user: DesktopUser,
    runner: CommandRunner = run_command,
    limits: Limits = DEFAULT_LIMITS,
) -> LockState:
    """Screen lock of a GSettings desktop, as ``gsettings`` resolves it for ``user``
    (the user's value, else the administrator's dconf default, else the schema's)."""
    keys = {
        "lock-enabled": desktop.screensaver,
        "lock-delay": desktop.screensaver,
        "idle-activation-enabled": desktop.screensaver,
        "idle-delay": desktop.session,
        "disable-lock-screen": desktop.lockdown,
    }
    values = {key: _gsettings_get(runner, user, schema, key) for key, schema in keys.items()}
    evidence = f"gsettings get {desktop.screensaver} / {desktop.session} (user {user.name})"
    numbers = [values["idle-delay"], values["lock-delay"]]
    if values["lock-enabled"] is None or not all(n and n.isdigit() for n in numbers):
        return LockState(
            desktop.name, user.name, None, f"{desktop.name} settings unreadable", evidence
        )
    reasons = []
    if values["lock-enabled"] != "true":
        reasons.append("lock-enabled false")
    if values["idle-activation-enabled"] == "false":
        reasons.append("idle-activation-enabled false")
    if values["disable-lock-screen"] == "true":
        reasons.append("disable-lock-screen true")
    ok, text = _judge(
        enabled=not reasons,
        idle=int(values["idle-delay"] or 0) * desktop.unit,
        lock_delay=int(values["lock-delay"] or 0) * desktop.unit,
        limits=limits,
        off_reason=", ".join(reasons),
    )
    return LockState(desktop.name, user.name, ok, text, evidence, desktop.fix)


def kde_lock(root: Path, user: DesktopUser, limits: Limits = DEFAULT_LIMITS) -> LockState:
    """KDE Plasma screen locker: ``/etc/xdg/kscreenlockerrc``, then the user's file
    (kiosk ``[$i]`` entries in the system file cannot be overridden)."""
    paths = ["/etc/xdg/kscreenlockerrc", f"{user.home.rstrip('/')}/.config/kscreenlockerrc"]
    values: dict[str, IniEntry] = {}
    locked: set[str] = set()
    for entry in _ini_files(root, paths):
        if entry.section != "Daemon" or entry.key in locked:
            continue
        values[entry.key] = entry
        if entry.immutable:
            locked.add(entry.key)

    def get(key: str, default: str) -> str:
        return values[key].value if key in values else default

    sources = sorted({f"{e.path}:{e.line}" for e in values.values()})
    evidence = "kscreenlockerrc [Daemon]: " + (", ".join(sources) or "KDE defaults")
    try:
        idle = float(get("Timeout", "5")) * 60
        grace = float(get("LockGrace", "5"))
    except ValueError:
        return LockState("KDE Plasma", user.name, None, "kscreenlockerrc unreadable", evidence)
    reasons = []
    if not _truthy(get("Autolock", "true")):
        reasons.append("Autolock=false")
    if not _truthy(get("RequirePassword", "true")):
        reasons.append("RequirePassword=false")
    ok, text = _judge(
        enabled=not reasons,
        idle=idle,
        lock_delay=grace,
        limits=limits,
        off_reason=", ".join(reasons),
    )
    return LockState("KDE Plasma", user.name, ok, text, evidence, KDE_FIX)


def check_screen_lock(
    root: Path = DEFAULT_ROOT,
    runner: CommandRunner = run_command,
    identity: Identity | None = None,
    limits: Limits = DEFAULT_LIMITS,
) -> CheckResult:
    spec = replace(
        SCREEN_LOCK,
        expected=f"locks within {_duration(limits.screen_idle_max_seconds)} idle, "
        f"password within {limits.screen_lock_max_delay} s",
    )
    gsettings = [d for d in GSETTINGS_DESKTOPS if _installed(root, *d.binaries)]
    kde = _installed(root, *KDE_BINARIES)
    others = [name for name, binary in OTHER_DESKTOPS.items() if _installed(root, binary)]
    if not gsettings and not kde:
        if others:
            return spec.skip(f"{', '.join(others)}: screen lock not read by this version")
        return spec.skip("no desktop environment installed")
    users = desktop_users(root, identity or Identity.current())
    if not users:
        return spec.skip("no desktop user found")
    states: list[LockState] = []
    for user in users:
        states += [gsettings_lock(d, user, runner, limits) for d in gsettings]
        if kde:
            states.append(kde_lock(root, user, limits))
    read = [s for s in states if s.ok is not None]
    if not read:
        return spec.skip("; ".join(s.text for s in states))
    many = len(users) > 1
    unread = [f"{s.desktop}{f' ({s.user})' if many else ''}" for s in states if s.ok is None]
    evidence = "; ".join(s.evidence for s in read)
    if unread or others:
        evidence += f"; not read: {', '.join(unread + others)}"
    actual = "; ".join(f"{s.desktop}{f' ({s.user})' if many else ''}: {s.text}" for s in read)
    if unread:  # a PASS must not hide a user or desktop that was never checked
        actual += f"; could not read {', '.join(unread)}"
    failed = [s for s in read if not s.ok]
    fixes = list(dict.fromkeys(s.fix for s in (failed or read) if s.fix))
    spec = replace(spec, remediation=" | ".join(fixes))
    return spec.result(FAIL if failed else PASS, actual, evidence)


# --------------------------------------------------------------------------------------
# login.autologin
# --------------------------------------------------------------------------------------

AUTOLOGIN = ControlSpec(
    "login.autologin",
    "accounts",
    "Automatic login disabled",
    "off",
    "HIGH",
)
GDM_BINARIES = ("/usr/sbin/gdm3", "/usr/sbin/gdm", "/usr/bin/gdm")
GDM_FILES = ("/etc/gdm3/custom.conf", "/etc/gdm3/daemon.conf", "/etc/gdm/custom.conf")
LIGHTDM_BINARIES = ("/usr/sbin/lightdm", "/usr/bin/lightdm")
SDDM_BINARIES = ("/usr/bin/sddm",)
#: agetty's ``--autologin USER``, ``--autologin=USER``, ``-a USER`` or ``-aUSER``.
_GETTY_AUTOLOGIN = re.compile(r"(?:--autologin(?:=|\s+)|\s-a\s*)([^\s=-]\S*)")


@dataclass(frozen=True)
class Autologin:
    manager: str
    user: str
    path: str
    line: int
    fix: str


def _last(entries: Sequence[IniEntry], key: str) -> IniEntry | None:
    found = [e for e in entries if e.key == key]
    return found[-1] if found else None


def _gdm_files(root: Path) -> list[str]:
    """The GDM config files to read. A GDM build reads one file (Debian: daemon.conf,
    Ubuntu: custom.conf); when both exist, the one the gdm3 package ships is it."""
    present = [p for p in GDM_FILES if _under(root, p).is_file()]
    shipped = set((_read(_under(root, "/var/lib/dpkg/info/gdm3.conffiles")) or "").split())
    return [p for p in present if p in shipped] or present


def gdm_autologin(root: Path) -> list[Autologin]:
    found = []
    for path in _gdm_files(root):
        daemon = [e for e in _ini_files(root, [path]) if e.section == "daemon"]
        for flag, user_key, label in (
            ("AutomaticLoginEnable", "AutomaticLogin", "automatic login"),
            ("TimedLoginEnable", "TimedLogin", "timed login"),
        ):
            enabled, user = _last(daemon, flag), _last(daemon, user_key)
            if enabled and _truthy(enabled.value) and user and user.value:
                found.append(
                    Autologin(
                        f"GDM {label}",
                        user.value,
                        path,
                        enabled.line,
                        f"Set {flag}=false in [daemon] of {path}",
                    )
                )
    return found


def lightdm_autologin(root: Path) -> list[Autologin]:
    files = [
        *_conf_d(root, "/usr/share/lightdm/lightdm.conf.d"),
        *_conf_d(root, "/etc/lightdm/lightdm.conf.d"),
        "/etc/lightdm/lightdm.conf",
    ]
    final: dict[str, IniEntry] = {}
    for entry in _ini_files(root, files):
        if entry.section.startswith("Seat") and entry.key == "autologin-user":
            # [SeatDefaults] is the old name of [Seat:*]; later files override earlier ones
            seat = "Seat:*" if entry.section == "SeatDefaults" else entry.section
            final[seat] = entry
    if "Seat:seat0" in final:  # the first seat's own setting overrides [Seat:*] for it
        final.pop("Seat:*", None)
    return [
        Autologin(
            f"LightDM [{e.section}]",
            e.value,
            e.path,
            e.line,
            f"Remove autologin-user from [{e.section}] in {e.path}",
        )
        for e in final.values()
        if e.value
    ]


def sddm_autologin(root: Path) -> list[Autologin]:
    files = [
        *_conf_d(root, "/usr/lib/sddm/sddm.conf.d"),
        *_conf_d(root, "/etc/sddm.conf.d"),
        "/etc/sddm.conf",
    ]
    user = _last([e for e in _ini_files(root, files) if e.section == "Autologin"], "User")
    if user is None or not user.value:
        return []
    fix = f"Empty User= in [Autologin] of {user.path}"
    return [Autologin("SDDM", user.value, user.path, user.line, fix)]


def getty_autologin(root: Path) -> list[Autologin]:
    """``agetty --autologin`` in a systemd getty or autovt override (console auto-login)."""
    found = []
    base = "/etc/systemd/system"
    for unit in _listdir(_under(root, base)):
        if "getty" not in unit and not unit.startswith("autovt@"):
            continue
        if unit.endswith(".service.d"):
            paths = _conf_d(root, f"{base}/{unit}")
        elif unit.endswith(".service"):
            paths = [f"{base}/{unit}"]
        else:
            continue
        for path in paths:
            for number, line in enumerate((_read(_under(root, path)) or "").splitlines(), 1):
                match = (
                    _GETTY_AUTOLOGIN.search(line) if line.strip().startswith("ExecStart") else None
                )
                if match:
                    fix = f"Remove --autologin from {path} and run systemctl daemon-reload"
                    found.append(Autologin(f"console ({unit})", match.group(1), path, number, fix))
    return found


def check_autologin(root: Path = DEFAULT_ROOT) -> CheckResult:
    managers = [
        name
        for name, binaries in (
            ("GDM", GDM_BINARIES),
            ("LightDM", LIGHTDM_BINARIES),
            ("SDDM", SDDM_BINARIES),
        )
        if _installed(root, *binaries)
    ]
    found = getty_autologin(root)
    if "GDM" in managers:
        found += gdm_autologin(root)
    if "LightDM" in managers:
        found += lightdm_autologin(root)
    if "SDDM" in managers:
        found += sddm_autologin(root)
    if found:
        first = found[0]
        actual = "on: " + ", ".join(f"{a.manager} as {a.user}" for a in found)
        evidence = "; ".join(f"{a.path}:{a.line}" for a in found)
        spec = replace(AUTOLOGIN, remediation=" | ".join(a.fix for a in found))
        result = spec.result(FAIL, actual, evidence, location=first.path)
        return replace(result, line=first.line)
    if not managers:
        return AUTOLOGIN.skip("no graphical login manager (GDM, LightDM, SDDM) installed")
    return AUTOLOGIN.result(PASS, "off", f"no automatic login configured for {', '.join(managers)}")


# --------------------------------------------------------------------------------------
# Entry point
# --------------------------------------------------------------------------------------


def run_endpoint_checks(
    *,
    root: Path = DEFAULT_ROOT,
    proc_root: Path = DEFAULT_PROC,
    sys_root: Path = DEFAULT_SYS,
    runner: CommandRunner = run_command,
    identity: Identity | None = None,
    limits: Limits = DEFAULT_LIMITS,
) -> tuple[FormFactor, list[CheckResult]]:
    """The four laptop and desktop controls, and the detected form factor."""
    mounts = read_mountinfo(proc_root)
    form = detect_form_factor(root, proc_root, sys_root, mounts)
    checks = [
        check_disk_encryption(form, mounts, proc_root, sys_root, runner),
        check_secure_boot(form, sys_root),
        check_screen_lock(root, runner, identity, limits),
        check_autologin(root),
    ]
    return form, checks
