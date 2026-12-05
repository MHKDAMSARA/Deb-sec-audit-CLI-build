"""Check the Linux laptop controls against a real kernel and real GNOME settings (CI only).

check_laptop_controls.py devices          as root: build plain, LUKS2, LVM-on-LUKS2 and
                                          encrypted-swap volumes on loop devices, check
                                          how disk.encryption reads each, then remove them
check_laptop_controls.py secureboot       compare boot.secureboot with mokutil --sb-state
check_laptop_controls.py gsettings EXPECT read GNOME's settings as this user
check_laptop_controls.py gsettings-root USER EXPECT
                                          as root: read USER's settings through runuser

Results are printed and also written as GitHub notices, which are public; job logs are
not. Every step runs a real command; nothing here is mocked.
"""

from __future__ import annotations

import subprocess
import sys
import tempfile
from pathlib import Path

from deb_sec_audit.endpoint import (
    GSETTINGS_DESKTOPS,
    BlockDevices,
    FormFactor,
    Identity,
    check_secure_boot,
    desktop_users,
    detect_form_factor,
    find_mount,
    gsettings_lock,
    mount_encryption,
    read_mountinfo,
    swap_encryption,
)

KEY = b"ci-test-passphrase-not-secret"
PBKDF = ["--pbkdf", "pbkdf2", "--pbkdf-force-iterations", "1000"]  # fast on a CI runner


def run(*args: str, stdin: bytes | None = None) -> str:
    proc = subprocess.run(args, input=stdin, capture_output=True, check=False)
    if proc.returncode != 0:
        sys.exit(f"{' '.join(args)} failed: {proc.stderr.decode(errors='replace').strip()}")
    return proc.stdout.decode().strip()


def quiet(*args: str) -> None:
    subprocess.run(args, capture_output=True, check=False)


def escape(text: str, *, property_value: bool = False) -> str:
    """Escape text for a GitHub workflow command; a title also needs ':' and ','."""
    text = text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    return text.replace(":", "%3A").replace(",", "%2C") if property_value else text


def notice(title: str, lines: list[str]) -> None:
    text = "\n".join(lines)
    print(text)
    print(f"::notice title={escape(title, property_value=True)}::{escape(text)}")


def fail(message: str) -> None:
    print(f"::error title=laptop controls::{escape(message)}")
    sys.exit(message)


def loop(image: Path) -> str:
    with image.open("wb") as handle:
        handle.truncate(64 * 1024 * 1024)
    return run("losetup", "--show", "-f", str(image))


def luks(device: str, name: str, keyfile: Path) -> str:
    run(
        "cryptsetup",
        "luksFormat",
        "--batch-mode",
        "--type",
        "luks2",
        *PBKDF,
        "--key-file",
        str(keyfile),
        device,
    )
    run("cryptsetup", "open", "--key-file", str(keyfile), device, name)
    return f"/dev/mapper/{name}"


def devices() -> None:
    work = Path(tempfile.mkdtemp(prefix="dsa-laptop-"))
    keyfile = work / "key"
    keyfile.write_bytes(KEY)
    loops: list[str] = []
    try:
        plain_dev = loop(work / "plain.img")
        luks_dev = loop(work / "luks.img")
        pv_dev = loop(work / "pv.img")
        swap_dev = loop(work / "swap.img")
        loops += [plain_dev, luks_dev, pv_dev, swap_dev]

        targets = {"plain": plain_dev, "luks": luks(luks_dev, "dsa-luks", keyfile)}
        pv = luks(pv_dev, "dsa-pv", keyfile)
        run("pvcreate", "-q", pv)
        run("vgcreate", "-q", "dsa-vg", pv)
        run("lvcreate", "-q", "-y", "-L", "32M", "-n", "root", "dsa-vg")
        targets["lvm-on-luks"] = "/dev/dsa-vg/root"
        for name, device in targets.items():
            run("mkfs.ext4", "-q", device)
            (work / name).mkdir()
            run("mount", device, str(work / name))
        run(
            "cryptsetup",
            "open",
            "--type",
            "plain",
            "--cipher",
            "aes-xts-plain64",
            "--key-size",
            "512",
            "--key-file",
            "/dev/urandom",
            swap_dev,
            "dsa-swap",
        )
        run("mkswap", "/dev/mapper/dsa-swap")
        run("swapon", "/dev/mapper/dsa-swap")

        mounts = read_mountinfo()
        block = BlockDevices()
        got = {}
        for name in targets:
            mount = find_mount(mounts, str(work / name))
            assert mount is not None, name
            got[name] = mount_encryption(mount, block)
        swap_name = Path(run("readlink", "-f", "/dev/mapper/dsa-swap")).name
        ours = {f"swap /dev/{swap_name}", "swap /dev/mapper/dsa-swap"}
        swaps = [s for s in swap_encryption(Path("/proc"), mounts, block) if s.what in ours]
        lines = [
            f"{name}: {state.kind or 'not encrypted'} ({state.chain})"
            for name, state in got.items()
        ]
        lines += [f"swap: {s.kind or 'not encrypted'} ({s.chain})" for s in swaps]
        form = detect_form_factor()
        lines.append(f"this runner: {form.kind} ({form.evidence})")
        notice("disk.encryption on real LUKS2, LVM and dm-crypt devices", lines)

        if got["plain"].kind is not None:
            fail("a plain ext4 loop device was reported as encrypted")
        if got["luks"].kind != "LUKS2":
            fail(f"LUKS2 volume read as {got['luks'].kind}")
        lvm = got["lvm-on-luks"]
        if lvm.kind != "LUKS2" or "[LVM]" not in lvm.chain or "[LUKS2]" not in lvm.chain:
            fail(f"LVM on LUKS2 read as {lvm.kind}: {lvm.chain}")
        if [s.kind for s in swaps] != ["PLAIN"]:
            fail(f"encrypted swap read as {[s.kind for s in swaps]}")
        if form.kind != "virtual machine":
            fail(f"a GitHub runner should be a virtual machine, got {form.kind}")
    finally:
        quiet("swapoff", "/dev/mapper/dsa-swap")
        for name in ("plain", "luks", "lvm-on-luks"):
            quiet("umount", str(work / name))
        quiet("vgchange", "-q", "-an", "dsa-vg")
        quiet("vgremove", "-q", "-f", "dsa-vg")
        for name in ("dsa-swap", "dsa-pv", "dsa-luks"):
            quiet("cryptsetup", "close", name)
        for device in loops:
            quiet("losetup", "-d", device)
        quiet("rm", "-rf", str(work))


def secureboot() -> None:
    sys_root = Path("/sys")
    result = check_secure_boot(FormFactor("laptop", "checked as if it were a laptop"), sys_root)
    if (sys_root / "firmware/efi").is_dir():
        mokutil = subprocess.run(["mokutil", "--sb-state"], capture_output=True, text=True)
        reference = (mokutil.stdout or mokutil.stderr).strip()
    else:
        reference = "no /sys/firmware/efi: BIOS boot"
    notice(
        "boot.secureboot compared with mokutil",
        [
            f"deb-sec-audit: {result.status} {result.actual} ({result.evidence})",
            f"reference: {reference}",
        ],
    )
    on = "SecureBoot enabled" in reference
    if (result.status == "PASS") != on:
        fail(f"boot.secureboot says {result.actual}, mokutil says {reference}")


def gsettings(expect: str, user_name: str | None = None) -> None:
    identity = Identity.current()
    users = desktop_users(Path("/"), identity)
    if user_name:
        users = [u for u in users if u.name == user_name]
    if not users:
        fail(f"no desktop user found for {user_name or identity.user}")
    gnome = GSETTINGS_DESKTOPS[0]
    state = gsettings_lock(gnome, users[0])
    how = "as the user" if users[0].is_self else "as root via runuser"
    notice(
        f"desktop.screenlock: real GNOME settings read {how}",
        [f"user {users[0].name}: ok={state.ok} {state.text}"],
    )
    if state.text != expect:
        fail(f"expected {expect!r}, read {state.text!r}")


if __name__ == "__main__":
    command = sys.argv[1]
    if command == "devices":
        devices()
    elif command == "secureboot":
        secureboot()
    elif command == "gsettings":
        gsettings(sys.argv[2])
    elif command == "gsettings-root":
        gsettings(sys.argv[3], sys.argv[2])
    else:
        sys.exit(__doc__)
