"""Laptop and desktop controls for Linux (endpoint.py), on synthetic /proc, /sys and /etc."""

from __future__ import annotations

import sys
from collections.abc import Sequence
from pathlib import Path
from typing import ClassVar

import pytest

from conftest import FakeRunner, ok, write_tree
from deb_sec_audit._utils import CommandResult
from deb_sec_audit.endpoint import (
    CONTAINER,
    DEFAULT_ROOT,
    DESKTOP,
    EFI_GLOBAL,
    GSETTINGS_DESKTOPS,
    LAPTOP,
    SERVER,
    UNKNOWN,
    VM,
    WSL,
    BlockDevices,
    DesktopUser,
    FormFactor,
    Identity,
    check_autologin,
    check_disk_encryption,
    check_screen_lock,
    check_secure_boot,
    desktop_users,
    detect_form_factor,
    gsettings_lock,
    kde_lock,
    parse_mountinfo,
)
from deb_sec_audit.hardening import FAIL, PASS, SKIP, Limits, run_hardening_audit
from deb_sec_audit.policy import parse_policy
from deb_sec_audit.remediate import generate_script

LAPTOP_FORM = FormFactor(LAPTOP, "DMI chassis type 10 (Notebook)")
DESKTOP_FORM = FormFactor(DESKTOP, "DMI chassis type 3 (Desktop)")
GNOME, CINNAMON, MATE = GSETTINGS_DESKTOPS
ALICE = DesktopUser("alice", 1000, "/home/alice", True)

# --------------------------------------------------------------------------------------
# Fixtures
# --------------------------------------------------------------------------------------


def mountinfo(*lines: tuple[str, str, str, str]) -> str:
    """(major:minor, mount point, fstype, source) -> /proc/self/mountinfo text."""
    return "".join(
        f"{20 + i} 1 {dev} / {point} rw,relatime shared:{i} - {fstype} {source} rw\n"
        for i, (dev, point, fstype, source) in enumerate(lines)
    )


def block(
    sys_root: Path,
    name: str,
    dev: str,
    *,
    uuid: str = "",
    dm_name: str = "",
    slaves: Sequence[str] = (),
) -> None:
    files = {f"class/block/{name}/dev": f"{dev}\n"}
    if uuid:
        files[f"class/block/{name}/dm/uuid"] = f"{uuid}\n"
        files[f"class/block/{name}/dm/name"] = f"{dm_name}\n"
    write_tree(sys_root, files)
    for slave in slaves:
        (sys_root / "class/block" / name / "slaves" / slave).mkdir(parents=True)


def lvm_on_luks(sys_root: Path) -> None:
    """The layout of Ubuntu's "encrypt the disk" install: ext4 on LVM on LUKS2."""
    block(sys_root, "nvme0n1p3", "259:3")
    block(
        sys_root,
        "dm-0",
        "253:0",
        uuid="CRYPT-LUKS2-0f1e2d3c4b5a69788796a5b4c3d2e1f0-dm_crypt-0",
        dm_name="dm_crypt-0",
        slaves=["nvme0n1p3"],
    )
    block(
        sys_root,
        "dm-1",
        "253:1",
        uuid="LVM-AbCdEfGhIjKlMnOpQrStUvWxYz012345AbCdEfGhIjKlMnOpQrStUvWxYz012345",
        dm_name="ubuntu--vg-ubuntu--lv",
        slaves=["dm-0"],
    )


def disk(
    tmp_path: Path,
    mounts: str,
    swaps: str = "",
    form: FormFactor = LAPTOP_FORM,
    runner: FakeRunner | None = None,
) -> tuple[str, str | None, str, str]:
    proc = write_tree(
        tmp_path / "proc",
        {"self/mountinfo": mounts, "swaps": "Filename Type Size Used Priority\n" + swaps},
    )
    result = check_disk_encryption(
        form, parse_mountinfo(mounts), proc, tmp_path / "sys", runner or FakeRunner({})
    )
    return result.status, result.actual, result.evidence, result.severity


# --------------------------------------------------------------------------------------
# Form factor
# --------------------------------------------------------------------------------------


def form_of(tmp_path: Path, sys_files: dict[str, str], proc_files: dict[str, str] | None = None):
    sys_root = write_tree(tmp_path / "sys", sys_files)
    proc = write_tree(tmp_path / "proc", proc_files or {})
    return detect_form_factor(tmp_path, proc, sys_root)


@pytest.mark.parametrize(
    ("chassis", "kind"),
    [("10", LAPTOP), ("31", LAPTOP), ("3", DESKTOP), ("35", DESKTOP), ("23", SERVER)],
)
def test_chassis_type_decides_the_form_factor(tmp_path: Path, chassis: str, kind: str) -> None:
    form = form_of(tmp_path, {"class/dmi/id/chassis_type": chassis + "\n"})
    assert form.kind == kind and f"chassis type {chassis}" in form.evidence
    assert form.endpoint == (kind in (LAPTOP, DESKTOP))


def test_battery_marks_a_laptop_whose_firmware_names_no_chassis(tmp_path: Path) -> None:
    files = {
        "class/power_supply/hidpp_battery_0/type": "Battery\n",  # a wireless mouse
        "class/power_supply/hidpp_battery_0/scope": "Device\n",
    }
    assert form_of(tmp_path, files).kind == UNKNOWN
    files["class/power_supply/BAT0/type"] = "Battery\n"
    assert form_of(tmp_path, files) == FormFactor(LAPTOP, "system battery BAT0")


def test_virtual_machines_wsl_and_containers_are_recognised(tmp_path: Path) -> None:
    chassis = {"class/dmi/id/chassis_type": "3\n"}  # Hyper-V and others report Desktop
    hv = form_of(tmp_path / "a", chassis, {"cpuinfo": "flags\t\t: fpu vme hypervisor lahf_lm\n"})
    assert hv.kind == VM
    qemu = form_of(tmp_path / "b", {**chassis, "class/dmi/id/sys_vendor": "QEMU\n"})
    assert (qemu.kind, qemu.evidence) == (VM, "DMI: QEMU")
    wsl = form_of(
        tmp_path / "c", chassis, {"sys/kernel/osrelease": "6.6.87.2-microsoft-standard-WSL2\n"}
    )
    assert wsl.kind == WSL
    (tmp_path / "d").mkdir()
    (tmp_path / "d" / ".dockerenv").write_text("")
    assert form_of(tmp_path / "d", chassis).kind == CONTAINER
    overlay = {"self/mountinfo": mountinfo(("0:52", "/", "overlay", "overlay"))}
    assert form_of(tmp_path / "e", chassis, overlay).kind == CONTAINER


def test_image_based_os_with_composefs_root_is_not_a_container(tmp_path: Path) -> None:
    ostree = mountinfo(
        ("259:3", "/sysroot", "ext4", "/dev/nvme0n1p3"), ("0:40", "/", "composefs", "composefs")
    )
    form = form_of(tmp_path, {"class/dmi/id/chassis_type": "9\n"}, {"self/mountinfo": ostree})
    assert form.kind == LAPTOP


# --------------------------------------------------------------------------------------
# disk.encryption
# --------------------------------------------------------------------------------------


def test_lvm_on_luks_root_with_zram_swap_passes(tmp_path: Path) -> None:
    lvm_on_luks(tmp_path / "sys")
    block(tmp_path / "sys", "zram0", "252:0")
    status, actual, evidence, severity = disk(
        tmp_path,
        mountinfo(("253:1", "/", "ext4", "/dev/mapper/ubuntu--vg-ubuntu--lv")),
        "/dev/zram0 partition 8388604 0 100\n",
    )
    assert status == PASS and severity == "HIGH"
    assert actual == "on: / (LUKS2), swap /dev/zram0 (zram)"
    assert "/ on dm-1 [LVM] → dm-0 [LUKS2]" in evidence


def test_plain_partition_fails_high_on_laptops_and_medium_on_desktops(tmp_path: Path) -> None:
    block(tmp_path / "sys", "nvme0n1p2", "259:2")
    mounts = mountinfo(("259:2", "/", "ext4", "/dev/nvme0n1p2"))
    assert disk(tmp_path, mounts)[:2] == (FAIL, "not encrypted: /")
    assert disk(tmp_path, mounts)[3] == "HIGH"
    assert disk(tmp_path, mounts, form=DESKTOP_FORM)[3] == "MEDIUM"


def test_separate_home_and_swap_partitions_must_be_encrypted_too(tmp_path: Path) -> None:
    sys_root = tmp_path / "sys"
    lvm_on_luks(sys_root)
    block(sys_root, "sda1", "8:1")
    block(sys_root, "sda2", "8:2")
    mounts = mountinfo(
        ("253:1", "/", "ext4", "/dev/mapper/ubuntu--vg-ubuntu--lv"),
        ("8:1", "/home", "ext4", "/dev/sda1"),
        ("0:61", "/home/alice/nas", "nfs4", "192.0.2.5:/export"),  # not a local disk
    )
    status, actual, _, _ = disk(tmp_path, mounts, "/dev/sda2 partition 2097148 0 -2\n")
    assert (status, actual) == (FAIL, "not encrypted: /home, swap /dev/sda2")


def test_swap_file_follows_its_filesystem_and_plain_crypt_swap_counts(tmp_path: Path) -> None:
    sys_root = tmp_path / "sys"
    lvm_on_luks(sys_root)
    block(sys_root, "sda3", "8:3")
    block(
        sys_root,
        "dm-2",
        "253:2",
        uuid="CRYPT-PLAIN-cryptswap",
        dm_name="cryptswap",
        slaves=["sda3"],
    )
    mounts = mountinfo(("253:1", "/", "ext4", "/dev/mapper/ubuntu--vg-ubuntu--lv"))
    swaps = "/swap.img file 4194300 0 -2\n/dev/mapper/cryptswap partition 2097148 0 -3\n"
    status, actual, evidence, _ = disk(tmp_path, mounts, swaps)
    assert status == PASS
    assert actual == "on: / (LUKS2), swap /swap.img (LUKS2), swap /dev/mapper/cryptswap (PLAIN)"
    assert "swap /swap.img in / on dm-1 [LVM]" in evidence


def test_btrfs_root_is_found_by_its_mapper_name(tmp_path: Path) -> None:
    # btrfs reports an anonymous device number; Fedora's default is btrfs on LUKS2.
    block(tmp_path / "sys", "nvme0n1p3", "259:3")
    block(
        tmp_path / "sys",
        "dm-0",
        "253:0",
        uuid="CRYPT-LUKS2-1234-luks-1234",
        dm_name="luks-1234",
        slaves=["nvme0n1p3"],
    )
    mounts = mountinfo(("0:36", "/", "btrfs", "/dev/mapper/luks-1234"))
    assert disk(tmp_path, mounts)[:2] == (PASS, "on: / (LUKS2)")


def test_raid_with_one_unencrypted_member_fails(tmp_path: Path) -> None:
    sys_root = tmp_path / "sys"
    block(sys_root, "sda1", "8:1")
    block(sys_root, "sdb1", "8:17")
    block(
        sys_root, "dm-0", "253:0", uuid="CRYPT-LUKS2-aa-luks-a", dm_name="luks-a", slaves=["sda1"]
    )
    block(sys_root, "md0", "9:0", slaves=["dm-0", "sdb1"])
    status, _, evidence, _ = disk(tmp_path, mountinfo(("9:0", "/", "ext4", "/dev/md0")))
    assert status == FAIL and "md0 → sdb1" in evidence


def test_integrity_and_verity_layers_are_not_encryption(tmp_path: Path) -> None:
    block(tmp_path, "dm-0", "253:0", uuid="CRYPT-VERITY-abc-root", dm_name="root")
    block(tmp_path, "dm-1", "253:1", uuid="CRYPT-BITLK-abc-win", dm_name="win")
    devices = BlockDevices(tmp_path)
    assert devices.crypt_kind("dm-0") is None
    assert devices.crypt_kind("dm-1") == "BITLK"


ZFS_GET = ("zfs", "get", "-H", "-o", "value", "encryption", "rpool/ROOT/ubuntu_abc123")
ZPOOL_LIST = ("zpool", "list", "-v", "-H", "-P", "-L", "rpool")


def zpool_listing(*devices: str) -> str:
    """``zpool list -v -H -P -L`` output: the pool, then one indented line per device."""
    rows = "".join(f"\t{d}\t952G\t412G\t540G\t-\t-\t8%\t43.2%\t-\tONLINE\n" for d in devices)
    return "rpool\t952G\t412G\t540G\t-\t-\t8%\t43%\t1.00x\tONLINE\t-\n" + rows


def test_zfs_native_encryption(tmp_path: Path) -> None:
    mounts = mountinfo(("0:45", "/", "zfs", "rpool/ROOT/ubuntu_abc123"))
    on = FakeRunner({ZFS_GET: ok("aes-256-gcm\n")})
    assert disk(tmp_path, mounts, runner=on)[:2] == (PASS, "on: / (ZFS aes-256-gcm)")
    block(tmp_path / "sys", "nvme0n1p3", "259:3")
    off = FakeRunner({ZFS_GET: ok("off\n"), ZPOOL_LIST: ok(zpool_listing("/dev/nvme0n1p3"))})
    status, actual, evidence, _ = disk(tmp_path, mounts, runner=off)
    assert (status, actual) == (FAIL, "not encrypted: /")
    assert "ZFS pool rpool (zfs get encryption rpool/ROOT/ubuntu_abc123: off) → nvme0n1p3" in (
        evidence
    )
    status, *_ = disk(tmp_path, mounts, runner=FakeRunner({}))
    assert status == SKIP
    no_pool = FakeRunner({ZFS_GET: ok("off\n")})  # zpool missing: cannot be decided
    assert disk(tmp_path, mounts, runner=no_pool)[0] == SKIP


def test_zfs_pool_on_luks_counts_as_encrypted(tmp_path: Path) -> None:
    # Native encryption off, but every device of the pool is a LUKS2 volume.
    sys_root = tmp_path / "sys"
    for n, (part, dm) in enumerate((("nvme0n1p3", "dm-0"), ("nvme1n1p3", "dm-1"))):
        block(sys_root, part, f"259:{3 + n}")
        uuid = f"CRYPT-LUKS2-{n}-crypt{n}"
        block(sys_root, dm, f"253:{n}", uuid=uuid, dm_name=f"crypt{n}", slaves=[part])
    mounts = mountinfo(("0:45", "/", "zfs", "rpool/ROOT/ubuntu_abc123"))
    mirror = "\tmirror-0\t952G\t412G\t540G\t-\t-\t8%\t43.2%\t-\tONLINE\n"
    listing = zpool_listing("/dev/dm-0", "/dev/dm-1").replace("\n", "\n" + mirror, 1)
    runner = FakeRunner({ZFS_GET: ok("off\n"), ZPOOL_LIST: ok(listing)})
    status, actual, evidence, _ = disk(tmp_path, mounts, runner=runner)
    assert (status, actual) == (PASS, "on: / (LUKS2)")
    assert "→ dm-0 [LUKS2] + dm-1 [LUKS2]" in evidence
    block(sys_root, "sdb1", "8:17")  # a third, plain device added to the pool
    listing = zpool_listing("/dev/dm-0", "/dev/dm-1", "/dev/sdb1")
    runner = FakeRunner({ZFS_GET: ok("off\n"), ZPOOL_LIST: ok(listing)})
    assert disk(tmp_path, mounts, runner=runner)[0] == FAIL


def overlay_root(lowerdir: str) -> str:
    return (
        f"30 1 0:52 / / rw,relatime shared:1 - overlay overlay "
        f"rw,lowerdir={lowerdir},upperdir=/media/root-rw/overlay,workdir=/media/root-rw/work\n"
    )


def test_overlayroot_laptop_is_not_a_container_and_follows_its_lower_disk(
    tmp_path: Path,
) -> None:
    # overlayroot (and Raspberry Pi OS's overlay file system): / is an overlay over the
    # real root, mounted read-only at /media/root-ro.
    lvm_on_luks(tmp_path / "sys")
    lower = mountinfo(("253:1", "/media/root-ro", "ext4", "/dev/mapper/ubuntu--vg-ubuntu--lv"))
    mounts = lower + overlay_root("/media/root-ro")
    form = form_of(tmp_path, {"class/dmi/id/chassis_type": "10\n"}, {"self/mountinfo": mounts})
    assert form.kind == LAPTOP
    assert disk(tmp_path, mounts)[:2] == (PASS, "on: / (LUKS2)")


def test_live_session_is_not_a_container_but_docker_is(tmp_path: Path) -> None:
    chassis = {"class/dmi/id/chassis_type": "10\n"}
    live = tmp_path / "live"
    (live / "run/live/rootfs/filesystem.squashfs").mkdir(parents=True)
    mounts = overlay_root("/run/live/rootfs/filesystem.squashfs/")
    assert form_of(live, chassis, {"self/mountinfo": mounts}).kind == LAPTOP
    docker = overlay_root("/var/lib/docker/overlay2/l/ABCDEF:/var/lib/docker/overlay2/l/GHIJK")
    assert form_of(tmp_path / "docker", chassis, {"self/mountinfo": docker}).kind == CONTAINER


def test_encryption_is_skipped_off_laptops_and_desktops(tmp_path: Path) -> None:
    mounts = mountinfo(("8:32", "/", "ext4", "/dev/sdc"))
    for form, words in (
        (FormFactor(WSL, "kernel 6.6.87.2-microsoft-standard-WSL2"), "BitLocker on Windows"),
        (FormFactor(VM, "DMI: QEMU"), "the host's own protection"),
        (FormFactor(SERVER, "DMI chassis type 23 (Rack Mount Chassis)"), "laptops and desktops"),
        (FormFactor(UNKNOWN, "no DMI chassis type and no system battery"), "not identified"),
    ):
        result = check_disk_encryption(form, parse_mountinfo(mounts), tmp_path, tmp_path)
        assert result.status == SKIP and words in result.evidence
        assert check_secure_boot(form, tmp_path).status == SKIP
    wsl = check_secure_boot(FormFactor(WSL, "kernel 6.6.87.2-microsoft-standard-WSL2"), tmp_path)
    assert "win.secureboot" in wsl.evidence and "BitLocker" not in wsl.evidence


def test_root_on_a_network_filesystem_is_skipped(tmp_path: Path) -> None:
    status, *_ = disk(tmp_path, mountinfo(("0:61", "/", "nfs4", "192.0.2.5:/root")))
    assert status == SKIP


# --------------------------------------------------------------------------------------
# boot.secureboot
# --------------------------------------------------------------------------------------


def efivar(sys_root: Path, name: str, value: int) -> None:
    path = sys_root / "firmware/efi/efivars" / f"{name}-{EFI_GLOBAL}"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"\x06\x00\x00\x00" + bytes([value]))


def test_secure_boot_states(tmp_path: Path) -> None:
    assert check_secure_boot(LAPTOP_FORM, tmp_path / "bios").actual == "off (legacy BIOS boot)"
    (tmp_path / "unmounted/firmware/efi/efivars").mkdir(parents=True)
    assert check_secure_boot(LAPTOP_FORM, tmp_path / "unmounted").status == SKIP
    efivar(tmp_path / "on", "SecureBoot", 1)
    efivar(tmp_path / "on", "SetupMode", 0)
    assert check_secure_boot(LAPTOP_FORM, tmp_path / "on").status == PASS
    efivar(tmp_path / "off", "SecureBoot", 0)
    assert check_secure_boot(LAPTOP_FORM, tmp_path / "off").actual == "off"
    efivar(tmp_path / "setup", "SecureBoot", 1)
    efivar(tmp_path / "setup", "SetupMode", 1)
    setup = check_secure_boot(DESKTOP_FORM, tmp_path / "setup")
    assert setup.status == FAIL and "setup mode" in (setup.actual or "")


# --------------------------------------------------------------------------------------
# desktop.screenlock
# --------------------------------------------------------------------------------------


class GSettings:
    """``gsettings get`` with schema defaults, as the real command prints them."""

    DEFAULTS: ClassVar[dict[str, dict[str, str]]] = {
        "org.gnome.desktop.screensaver": {
            "lock-enabled": "true",
            "lock-delay": "uint32 0",
            "idle-activation-enabled": "true",
        },
        "org.gnome.desktop.session": {"idle-delay": "uint32 300"},
        "org.gnome.desktop.lockdown": {"disable-lock-screen": "false"},
        "org.cinnamon.desktop.screensaver": {
            "lock-enabled": "true",
            "lock-delay": "uint32 0",
            "idle-activation-enabled": "true",
        },
        "org.cinnamon.desktop.session": {"idle-delay": "uint32 900"},
        "org.cinnamon.desktop.lockdown": {"disable-lock-screen": "false"},
        "org.mate.screensaver": {
            "lock-enabled": "true",
            "lock-delay": "0",
            "idle-activation-enabled": "true",
        },
        "org.mate.session": {"idle-delay": "5"},
        "org.mate.lockdown": {"disable-lock-screen": "false"},
    }

    def __init__(self, changes: dict[str, str] | None = None) -> None:
        """``changes``: ``{"SCHEMA KEY": "printed value"}``."""
        self.values = {schema: dict(keys) for schema, keys in self.DEFAULTS.items()}
        for name, value in (changes or {}).items():
            schema, key = name.split()
            self.values[schema][key] = value
        self.calls: list[tuple[str, ...]] = []

    def __call__(self, args: Sequence[str]) -> CommandResult | None:
        argv = tuple(args)
        if "gsettings" not in argv:
            return None  # ss, systemctl... are not installed here
        self.calls.append(argv)
        i = argv.index("gsettings")
        schema, key = argv[i + 2], argv[i + 3]
        if schema not in self.values:
            return CommandResult(1, "", f"No such schema “{schema}”\n")
        return ok(self.values[schema][key] + "\n")


def test_gnome_defaults_lock_after_five_minutes() -> None:
    state = gsettings_lock(GNOME, ALICE, GSettings())
    assert (state.ok, state.text) == (True, "locks after 5 min idle")


@pytest.mark.parametrize(
    ("change", "text"),
    [
        ({"org.gnome.desktop.session idle-delay": "uint32 0"}, "never locks when idle"),
        ({"org.gnome.desktop.screensaver lock-enabled": "false"}, "lock off (lock-enabled false)"),
        (
            {"org.gnome.desktop.lockdown disable-lock-screen": "true"},
            "lock off (disable-lock-screen true)",
        ),
        (
            {"org.gnome.desktop.screensaver lock-delay": "uint32 600"},
            "locks after 5 min idle + 10 min",
        ),
        ({"org.gnome.desktop.session idle-delay": "uint32 3600"}, "locks after 60 min idle"),
    ],
)
def test_gnome_weak_settings_fail(change: dict[str, str], text: str) -> None:
    state = gsettings_lock(GNOME, ALICE, GSettings(change))
    assert (state.ok, state.text) == (False, text)


def test_mate_counts_minutes_and_cinnamon_follows_the_policy_limit() -> None:
    assert gsettings_lock(MATE, ALICE, GSettings()).text == "locks after 5 min idle"
    late = gsettings_lock(MATE, ALICE, GSettings({"org.mate.screensaver lock-delay": "1"}))
    assert (late.ok, late.text) == (False, "locks after 5 min idle + 1 min")
    assert gsettings_lock(CINNAMON, ALICE, GSettings()).ok is True  # 900 s = the CIS limit
    strict = Limits(screen_idle_max_seconds=600)
    assert gsettings_lock(CINNAMON, ALICE, GSettings(), strict).ok is False


def test_kde_defaults_user_overrides_and_kiosk_locks(tmp_path: Path) -> None:
    assert kde_lock(tmp_path, ALICE).text == "locks after 5 min idle + 5 s"
    user_rc = "home/alice/.config/kscreenlockerrc"
    write_tree(tmp_path, {user_rc: "[Daemon]\nAutolock=false\n"})
    off = kde_lock(tmp_path, ALICE)
    assert (off.ok, off.text) == (False, "lock off (Autolock=false)")
    assert "/home/alice/.config/kscreenlockerrc:2" in off.evidence
    write_tree(tmp_path, {"etc/xdg/kscreenlockerrc": "[Daemon]\nAutolock[$i]=true\nTimeout=10\n"})
    assert kde_lock(tmp_path, ALICE).text == "locks after 10 min idle + 5 s"  # kiosk wins
    write_tree(tmp_path, {user_rc: "[Daemon]\nTimeout=30\nLockGrace=60\n"})
    assert kde_lock(tmp_path, ALICE).ok is False
    write_tree(tmp_path, {user_rc: "[Daemon]\nRequirePassword=false\n"})
    assert kde_lock(tmp_path, ALICE).text == "lock off (RequirePassword=false)"


PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
    "alice:x:1000:1000:Alice:/home/alice:/bin/bash\n"
    "bob:x:1001:1001:Bob:/home/bob:/bin/zsh\n"
    "svc:x:1002:1002::/home/svc:/usr/sbin/nologin\n"
    "nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n"
)


def desktop_root(tmp_path: Path, *binaries: str) -> Path:
    files = {"etc/passwd": PASSWD, **{b.lstrip("/"): "" for b in binaries}}
    for home in ("home/alice", "home/bob", "home/svc"):
        (tmp_path / home).mkdir(parents=True, exist_ok=True)
    return write_tree(tmp_path, files)


def test_whose_settings_are_read(tmp_path: Path) -> None:
    root = desktop_root(tmp_path)
    assert desktop_users(root, Identity(1000, "alice", None)) == [ALICE]
    assert [u.name for u in desktop_users(root, Identity(0, "root", "bob"))] == ["bob"]
    every = desktop_users(root, Identity(0, "root", None))  # the daily job
    assert [(u.name, u.is_self) for u in every] == [("alice", False), ("bob", False)]
    # Not in this root's /etc/passwd, and the system's user database is not consulted
    # for a root other than "/": nobody to read, rather than a guessed home directory.
    assert desktop_users(root, Identity(0, "root", "jdoe")) == []


def test_directory_users_come_from_the_system_user_database(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # An SSSD/LDAP user runs `sudo deb-sec-audit scan`: not in /etc/passwd, but known to
    # NSS (pwd.getpwnam), which gives the real home directory.
    class Entry:
        pw_name, pw_uid, pw_dir = "jdoe", 1234567, "/home/EXAMPLE/jdoe"

    class FakePwd:
        @staticmethod
        def getpwnam(name: str) -> Entry:
            if name != "jdoe":
                raise KeyError(name)
            return Entry()

        @staticmethod
        def getpwuid(uid: int) -> Entry:
            if uid != Entry.pw_uid:
                raise KeyError(uid)
            return Entry()

    monkeypatch.setitem(sys.modules, "pwd", FakePwd)
    jdoe = DesktopUser("jdoe", 1234567, "/home/EXAMPLE/jdoe", False)
    assert desktop_users(DEFAULT_ROOT, Identity(0, "root", "jdoe")) == [jdoe]
    assert desktop_users(DEFAULT_ROOT, Identity(1234567, "jdoe", None)) == [
        DesktopUser("jdoe", 1234567, "/home/EXAMPLE/jdoe", True)
    ]


def test_a_user_whose_settings_cannot_be_read_is_reported(tmp_path: Path) -> None:
    root = desktop_root(tmp_path, "/usr/bin/gnome-shell")
    gsettings = GSettings()

    def runner(args: Sequence[str]) -> CommandResult | None:
        if "bob" in args:  # e.g. bob's home is an encrypted volume that is not mounted
            return CommandResult(1, "", "dconf: unable to open the user database\n")
        return gsettings(args)

    result = check_screen_lock(root, runner, Identity(0, "root", None))
    assert result.status == PASS  # what could be read passes...
    assert result.actual == "GNOME (alice): locks after 5 min idle; could not read GNOME (bob)"
    assert "not read: GNOME (bob)" in result.evidence  # ...and the gap is visible


def test_root_reads_each_users_settings_as_that_user(tmp_path: Path) -> None:
    root = desktop_root(tmp_path, "/usr/bin/gnome-shell")
    gsettings = GSettings()
    result = check_screen_lock(root, gsettings, Identity(0, "root", None))
    assert result.status == PASS
    assert result.actual == (
        "GNOME (alice): locks after 5 min idle; GNOME (bob): locks after 5 min idle"
    )
    assert gsettings.calls[0][:9] == (
        "runuser", "-u", "alice", "--", "env", "-u", "XDG_CONFIG_HOME", "HOME=/home/alice",
        "gsettings",
    )  # fmt: skip
    own = GSettings()
    check_screen_lock(root, own, Identity(1000, "alice", None))
    assert own.calls[0][0] == "gsettings"


def test_screen_lock_fails_with_the_desktops_own_fix(tmp_path: Path) -> None:
    root = desktop_root(tmp_path, "/usr/bin/gnome-shell", "/usr/bin/plasmashell")
    write_tree(root, {"home/alice/.config/kscreenlockerrc": "[Daemon]\nAutolock=false\n"})
    result = check_screen_lock(root, GSettings(), Identity(1000, "alice", None))
    assert result.status == FAIL
    assert result.actual == "GNOME: locks after 5 min idle; KDE Plasma: lock off (Autolock=false)"
    assert result.remediation.startswith("System Settings > Screen Locking")
    assert result.expected == "locks within 15 min idle, password within 5 s"


def test_screen_lock_skips_without_a_readable_desktop(tmp_path: Path) -> None:
    alice = Identity(1000, "alice", None)
    assert (
        "no desktop environment" in check_screen_lock(tmp_path / "a", GSettings(), alice).evidence
    )
    xfce = desktop_root(tmp_path / "b", "/usr/bin/xfce4-session")
    assert check_screen_lock(xfce, GSettings(), alice).evidence.startswith("Xfce:")
    gnome = desktop_root(tmp_path / "c", "/usr/bin/gnome-shell")
    missing = check_screen_lock(gnome, FakeRunner({}), alice)  # gsettings not installed
    assert missing.status == SKIP and "unreadable" in missing.evidence


# --------------------------------------------------------------------------------------
# login.autologin
# --------------------------------------------------------------------------------------

GDM_AUTOLOGIN = """\
# GDM configuration storage
[daemon]
AutomaticLoginEnable=True
AutomaticLogin=alice

[security]
"""


def test_gdm_automatic_and_timed_login(tmp_path: Path) -> None:
    root = write_tree(tmp_path, {"usr/sbin/gdm3": "", "etc/gdm3/custom.conf": "[daemon]\n"})
    clean = check_autologin(root)
    assert (clean.status, clean.actual) == (PASS, "off")
    write_tree(root, {"etc/gdm3/custom.conf": GDM_AUTOLOGIN})
    result = check_autologin(root)
    assert (result.status, result.actual) == (FAIL, "on: GDM automatic login as alice")
    assert (result.location, result.line) == ("/etc/gdm3/custom.conf", 3)
    assert "AutomaticLoginEnable=false" in result.remediation
    timed = "[daemon]\nTimedLoginEnable=true\nTimedLogin=guest\nTimedLoginDelay=10\n"
    write_tree(root, {"etc/gdm3/custom.conf": timed})
    assert check_autologin(root).actual == "on: GDM timed login as guest"


def test_lightdm_and_sddm_later_files_win(tmp_path: Path) -> None:
    root = write_tree(
        tmp_path,
        {
            "usr/sbin/lightdm": "",
            "usr/share/lightdm/lightdm.conf.d/50-vendor.conf": "[Seat:*]\nautologin-user=alice\n",
            "etc/lightdm/lightdm.conf": "[Seat:*]\nautologin-user=\n",
        },
    )
    assert check_autologin(root).status == PASS
    write_tree(root, {"etc/lightdm/lightdm.conf": "[SeatDefaults]\n"})
    assert check_autologin(root).actual == "on: LightDM [Seat:*] as alice"

    # [SeatDefaults] is the old name of [Seat:*], so a later [Seat:*] overrides it...
    write_tree(
        root,
        {
            "usr/share/lightdm/lightdm.conf.d/50-vendor.conf": "[SeatDefaults]\nautologin-user=a\n",
            "etc/lightdm/lightdm.conf": "[Seat:*]\nautologin-user=\n",
        },
    )
    assert check_autologin(root).status == PASS
    # ...and the first seat's own section overrides [Seat:*] for that seat.
    write_tree(
        root,
        {"etc/lightdm/lightdm.conf": "[Seat:*]\nautologin-user=a\n[Seat:seat0]\nautologin-user=\n"},
    )
    assert check_autologin(root).status == PASS

    sddm = write_tree(
        tmp_path / "sddm",
        {"usr/bin/sddm": "", "etc/sddm.conf.d/kde_settings.conf": "[Autologin]\nUser=bob\n"},
    )
    assert check_autologin(sddm).actual == "on: SDDM as bob"
    write_tree(sddm, {"etc/sddm.conf": "[Autologin]\nUser=\n"})
    assert check_autologin(sddm).status == PASS


def test_console_autologin_counts_without_a_login_manager(tmp_path: Path) -> None:
    assert check_autologin(tmp_path).status == SKIP
    override = (
        "[Service]\nExecStart=\nExecStart=-/sbin/agetty --autologin root --noclear %I $TERM\n"
    )
    write_tree(tmp_path, {"etc/systemd/system/getty@tty1.service.d/override.conf": override})
    result = check_autologin(tmp_path)
    assert (result.status, result.actual) == (FAIL, "on: console (getty@tty1.service.d) as root")
    assert result.line == 3


@pytest.mark.parametrize(
    ("unit", "exec_start", "user"),
    [
        ("getty@tty1.service.d", "-/sbin/agetty --autologin=kiosk --noclear %I $TERM", "kiosk"),
        ("getty@tty1.service.d", "-/sbin/agetty -a alice --noclear %I $TERM", "alice"),
        ("getty@tty1.service.d", "-/sbin/agetty -aalice %I $TERM", "alice"),
        ("autovt@tty2.service.d", "-/sbin/agetty --autologin bob %I $TERM", "bob"),
    ],
)
def test_every_spelling_of_console_autologin_is_found(
    tmp_path: Path, unit: str, exec_start: str, user: str
) -> None:
    override = f"[Service]\nExecStart=\nExecStart={exec_start}\n"
    write_tree(tmp_path, {f"etc/systemd/system/{unit}/autologin.conf": override})
    result = check_autologin(tmp_path)
    assert (result.status, result.actual) == (FAIL, f"on: console ({unit}) as {user}")


def test_noclear_alone_is_not_autologin(tmp_path: Path) -> None:
    override = "[Service]\nExecStart=\nExecStart=-/sbin/agetty -o '-p -- \\\\u' --noclear - $TERM\n"
    write_tree(tmp_path, {"etc/systemd/system/getty@tty1.service.d/noclear.conf": override})
    assert check_autologin(tmp_path).status == SKIP  # nothing found, no login manager


def test_gdm_reads_only_the_file_its_package_ships(tmp_path: Path) -> None:
    # Debian's gdm3 reads daemon.conf; a custom.conf left over from elsewhere is ignored.
    root = write_tree(
        tmp_path,
        {
            "usr/sbin/gdm3": "",
            "etc/gdm3/custom.conf": GDM_AUTOLOGIN,
            "etc/gdm3/daemon.conf": "[daemon]\nAutomaticLoginEnable=false\n",
            "var/lib/dpkg/info/gdm3.conffiles": "/etc/gdm3/daemon.conf\n/etc/gdm3/Xsession\n",
        },
    )
    assert check_autologin(root).status == PASS
    write_tree(root, {"var/lib/dpkg/info/gdm3.conffiles": "/etc/gdm3/custom.conf\n"})  # Ubuntu
    assert check_autologin(root).actual == "on: GDM automatic login as alice"


# --------------------------------------------------------------------------------------
# The whole audit, the fix script and the policy
# --------------------------------------------------------------------------------------


def test_laptop_audit_end_to_end(tmp_path: Path) -> None:
    sys_root = write_tree(tmp_path / "sys", {"class/dmi/id/chassis_type": "10\n"})
    block(sys_root, "nvme0n1p2", "259:2")
    efivar(sys_root, "SecureBoot", 0)
    mounts = mountinfo(("259:2", "/", "ext4", "/dev/nvme0n1p2"))
    proc = write_tree(tmp_path / "proc", {"self/mountinfo": mounts})
    root = desktop_root(tmp_path / "root", "/usr/bin/gnome-shell", "/usr/sbin/gdm3")
    write_tree(root, {"etc/gdm3/custom.conf": GDM_AUTOLOGIN})
    report = run_hardening_audit(
        proc_root=proc,
        sys_root=sys_root,
        etc_root=root / "etc",
        sshd_config=tmp_path / "sshd_config",
        apt_dir=tmp_path / "apt",
        suid_dirs=[],
        runner=GSettings({"org.gnome.desktop.session idle-delay": "uint32 0"}),
        root=root,
        identity=Identity(1000, "alice", None),
    )
    assert report.to_dict()["form_factor"] == LAPTOP
    status = {c.control_id: c.status for c in report.checks}
    for control in ("disk.encryption", "boot.secureboot", "desktop.screenlock", "login.autologin"):
        assert status[control] == FAIL, control
    script = generate_script(report.checks)
    for control in ("disk.encryption", "boot.secureboot", "desktop.screenlock", "login.autologin"):
        assert f"# [{control}]" in script  # manual review: nothing here is changed for you


def test_policy_sets_the_idle_limit() -> None:
    policy = parse_policy("[limits]\nscreen_idle_max_seconds = 300\n")
    assert policy.limits.screen_idle_max_seconds == 300
    with pytest.raises(ValueError, match="screen_idle_max_seconds"):
        parse_policy("[limits]\nscreen_idle_max_seconds = 0\n")
