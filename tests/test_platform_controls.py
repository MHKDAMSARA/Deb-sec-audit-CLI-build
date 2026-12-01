"""AppArmor, unattended-upgrades and mount-hardening controls (all fixture-driven)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from conftest import FakeRunner, ok, write_tree
from deb_sec_audit._utils import CommandResult
from deb_sec_audit.hardening import (
    FAIL,
    PASS,
    SKIP,
    CheckResult,
    apt_conf_files,
    check_apparmor,
    check_mounts,
    check_unattended_upgrades,
    effective_apt_settings,
    parse_aa_status,
    parse_apparmor_profiles,
    parse_apt_conf,
    parse_proc_mounts,
)


def by_id(results: list[CheckResult]) -> dict[str, CheckResult]:
    return {r.control_id: r for r in results}


# ---------------------------------------------------------------- AppArmor

PROFILES = """\
/usr/sbin/cupsd (enforce)
/usr/bin/man (enforce)
snap.lxd.lxc (enforce)
/usr/lib/snapd/snap-confine//mount-namespace-capture-helper (enforce)
example-browser (unconfined)
"""


def make_sys(tmp_path: Path, enabled: str | None = "Y", profiles: str | None = None) -> Path:
    root = tmp_path / "sys"
    (root / "module").mkdir(parents=True, exist_ok=True)
    files: dict[str, str] = {}
    if enabled is not None:
        files["module/apparmor/parameters/enabled"] = f"{enabled}\n"
    if profiles is not None:
        files["kernel/security/apparmor/profiles"] = profiles
    return write_tree(root, files)


def test_parse_apparmor_profiles_counts_modes() -> None:
    assert parse_apparmor_profiles(PROFILES) == {"enforce": 4, "unconfined": 1}


def test_apparmor_enforcing_passes(tmp_path: Path) -> None:
    results = by_id(check_apparmor(make_sys(tmp_path, "Y", PROFILES), runner=None))
    assert results["apparmor.enabled"].status == PASS
    enforce = results["apparmor.enforce"]
    assert enforce.status == PASS
    assert enforce.actual == "0 in complain mode"
    assert enforce.evidence.startswith("4 enforce / 0 complain / 1 other")


def test_apparmor_complain_mode_fails(tmp_path: Path) -> None:
    sys_root = make_sys(tmp_path, "Y", PROFILES + "/usr/sbin/example-daemon (complain)\n")
    enforce = by_id(check_apparmor(sys_root, runner=None))["apparmor.enforce"]
    assert enforce.status == FAIL
    assert enforce.actual == "1 in complain mode"


def test_apparmor_disabled_fails_both(tmp_path: Path) -> None:
    results = by_id(check_apparmor(make_sys(tmp_path, "N"), runner=None))
    assert results["apparmor.enabled"].status == FAIL
    assert results["apparmor.enabled"].actual == "N"
    assert results["apparmor.enforce"].status == FAIL
    assert results["apparmor.enforce"].actual == "AppArmor not enabled"


def test_apparmor_module_missing_fails(tmp_path: Path) -> None:
    results = by_id(check_apparmor(make_sys(tmp_path, enabled=None), runner=None))
    assert results["apparmor.enabled"].status == FAIL
    assert results["apparmor.enabled"].actual == "not loaded"


def test_apparmor_no_sysfs_skips(tmp_path: Path) -> None:
    results = check_apparmor(tmp_path / "nowhere", runner=None)
    assert [r.status for r in results] == [SKIP, SKIP]


def test_apparmor_profiles_unreadable_skips_for_fixtures(tmp_path: Path) -> None:
    # aa-status is only consulted for the live /sys tree, never for a fixture root.
    runner = FakeRunner({("aa-status",): ok('{"profiles": {"/usr/bin/man": "enforce"}}')})
    enforce = by_id(check_apparmor(make_sys(tmp_path, "Y"), runner=runner))["apparmor.enforce"]
    assert enforce.status == SKIP
    assert "unreadable" in enforce.evidence
    assert runner.calls == []


def test_parse_aa_status_json_and_text() -> None:
    data = {"version": "2", "profiles": {"/usr/bin/man": "enforce", "/usr/sbin/x": "complain"}}
    assert parse_aa_status(json.dumps(data)) == {"enforce": 1, "complain": 1}
    text = (
        "apparmor module is loaded.\n12 profiles are loaded.\n"
        "10 profiles are in enforce mode.\n2 profiles are in complain mode.\n"
        "3 processes are in enforce mode.\n"
    )
    assert parse_aa_status(text) == {"enforce": 10, "complain": 2}
    assert parse_aa_status("You do not have enough privilege to read the profile set.") is None


# ---------------------------------------------------------------- unattended upgrades


def test_parse_apt_conf_flat_nested_and_comments() -> None:
    text = """\
// line comment
# hash comment and #clear directives are ignored
APT::Periodic::Update-Package-Lists "1";  // trailing comment
/* block
   comment */ APT {
  Periodic {
    Unattended-Upgrade "1";
    AutocleanInterval "7";
  };
};
Unattended-Upgrade::Allowed-Origins { "${distro_id}:${distro_codename}-security"; };
Acquire::http::Proxy "http://192.0.2.1:3128/";
"""
    settings = {s.key: (s.value, s.line) for s in parse_apt_conf(text, "test.conf")}
    assert settings["APT::Periodic::Update-Package-Lists"] == ("1", 3)
    assert settings["APT::Periodic::Unattended-Upgrade"] == ("1", 7)
    assert settings["APT::Periodic::AutocleanInterval"] == ("7", 8)
    assert settings["Acquire::http::Proxy"] == ("http://192.0.2.1:3128/", 12)
    assert not any(k.startswith("Unattended-Upgrade::Allowed-Origins::") for k in settings)


def test_apt_files_order_and_name_filter(tmp_path: Path) -> None:
    apt = write_tree(
        tmp_path / "apt",
        {
            "apt.conf.d/20auto-upgrades": "",
            "apt.conf.d/50unattended-upgrades": "",
            "apt.conf.d/99-local.conf": "",
            "apt.conf.d/20auto-upgrades.dpkg-old": "",  # ignored: wrong extension
            "apt.conf.d/bad name": "",  # ignored: invalid character
            "apt.conf": "",
        },
    )
    assert [p.name for p in apt_conf_files(apt)] == [
        "20auto-upgrades",
        "50unattended-upgrades",
        "99-local.conf",
        "apt.conf",
    ]


def test_apt_last_value_wins_across_files(tmp_path: Path) -> None:
    apt = write_tree(
        tmp_path / "apt",
        {
            "apt.conf.d/20auto-upgrades": (
                'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n'
            ),
            "apt.conf.d/99-disable": 'APT::Periodic::Unattended-Upgrade "0";\n',
        },
    )
    effective = effective_apt_settings(apt)
    winner = effective["apt::periodic::unattended-upgrade"]
    assert winner.value == "0"
    assert winner.where.endswith("apt.conf.d/99-disable:1")


def make_binary(tmp_path: Path) -> Path:
    return (
        write_tree(tmp_path, {"bin/unattended-upgrade": "#!/bin/sh\n"})
        / "bin"
        / ("unattended-upgrade")
    )


def test_unattended_upgrades_enabled_passes(tmp_path: Path) -> None:
    apt = write_tree(
        tmp_path / "apt",
        {
            "apt.conf.d/20auto-upgrades": (
                'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n'
            )
        },
    )
    results = by_id(check_unattended_upgrades(apt, None, make_binary(tmp_path)))
    assert results["apt.update-package-lists"].status == PASS
    unattended = results["apt.unattended-upgrade"]
    assert unattended.status == PASS
    assert unattended.evidence.endswith("apt.conf.d/20auto-upgrades:2")
    assert unattended.line == 2


def test_unattended_upgrades_disabled_by_later_file(tmp_path: Path) -> None:
    apt = write_tree(
        tmp_path / "apt",
        {
            "apt.conf.d/20auto-upgrades": 'APT::Periodic::Unattended-Upgrade "1";\n',
            "apt.conf.d/99-disable": 'APT::Periodic::Unattended-Upgrade "0";\n',
        },
    )
    results = by_id(check_unattended_upgrades(apt, None, make_binary(tmp_path)))
    assert results["apt.unattended-upgrade"].status == FAIL
    assert results["apt.unattended-upgrade"].actual == "0"
    assert results["apt.update-package-lists"].actual == "unset (APT default 0)"


def test_unattended_upgrades_requires_package(tmp_path: Path) -> None:
    apt = write_tree(
        tmp_path / "apt", {"apt.conf.d/20auto-upgrades": 'APT::Periodic::Unattended-Upgrade "1";'}
    )
    unattended = by_id(check_unattended_upgrades(apt, None, tmp_path / "missing"))[
        "apt.unattended-upgrade"
    ]
    assert unattended.status == FAIL
    assert unattended.actual == "1 (unattended-upgrades not installed)"


def test_unattended_upgrades_skips_without_apt(tmp_path: Path) -> None:
    results = check_unattended_upgrades(tmp_path / "no-apt", None)
    assert [r.status for r in results] == [SKIP, SKIP]


def test_apt_config_dump_not_used_for_fixture_dirs(tmp_path: Path) -> None:
    apt = write_tree(
        tmp_path / "apt", {"apt.conf.d/20auto-upgrades": 'APT::Periodic::Unattended-Upgrade "0";'}
    )
    runner = FakeRunner({("apt-config",): ok('APT::Periodic::Unattended-Upgrade "1";\n')})
    check_unattended_upgrades(apt, runner, make_binary(tmp_path))
    assert runner.calls == []


def test_apt_config_dump_parsing() -> None:
    from deb_sec_audit.hardening import apt_config_dump

    dump = 'APT "";\nAPT::Periodic "";\nAPT::Periodic::Unattended-Upgrade "1";\n'
    assert apt_config_dump(FakeRunner({("apt-config",): ok(dump)})) == {
        "apt": "",
        "apt::periodic": "",
        "apt::periodic::unattended-upgrade": "1",
    }
    assert apt_config_dump(FakeRunner({("apt-config",): CommandResult(100, "", "E")})) is None


# ---------------------------------------------------------------- mounts

MOUNTS = """\
overlay / overlay rw,relatime 0 0
proc /proc proc rw,nosuid,nodev,noexec,relatime 0 0
tmpfs /tmp tmpfs rw,nosuid,nodev,relatime 0 0
tmpfs /dev/shm tmpfs rw,nosuid,nodev,relatime 0 0
tmpfs /dev/shm tmpfs rw,nosuid,nodev,noexec,relatime 0 0
tmpfs /mnt/lab\\040data tmpfs rw 0 0
"""


def make_proc_mounts(tmp_path: Path, text: str) -> Path:
    return write_tree(tmp_path / "proc", {"mounts": text})


def test_parse_proc_mounts_last_entry_wins_and_unescapes() -> None:
    mounts = parse_proc_mounts(MOUNTS)
    assert "noexec" in mounts["/dev/shm"].options  # second (visible) mount wins
    assert mounts["/dev/shm"].line == 5
    assert "/mnt/lab data" in mounts


def test_mount_options_checked(tmp_path: Path) -> None:
    results = by_id(check_mounts(make_proc_mounts(tmp_path, MOUNTS)))
    assert len(results) == 6
    assert results["mount./tmp.nodev"].status == PASS
    assert results["mount./tmp.nosuid"].status == PASS
    tmp_noexec = results["mount./tmp.noexec"]
    assert tmp_noexec.status == FAIL and tmp_noexec.actual == "missing"
    assert tmp_noexec.line == 3
    assert all(results[f"mount./dev/shm.{o}"].status == PASS for o in ("nodev", "nosuid", "noexec"))


def test_tmp_not_a_separate_mount(tmp_path: Path) -> None:
    proc = make_proc_mounts(tmp_path, "overlay / overlay rw,relatime 0 0\n")
    results = by_id(check_mounts(proc))
    assert results["mount./tmp.noexec"].actual == "not a separate mount"
    assert all(r.status == FAIL for r in results.values())


@pytest.mark.parametrize("option", ["nodev", "nosuid", "noexec"])
def test_mounts_skip_without_proc(tmp_path: Path, option: str) -> None:
    assert by_id(check_mounts(tmp_path / "nowhere"))[f"mount./tmp.{option}"].status == SKIP
