"""v0.3 multi-distro behaviour: firewalld, SELinux/MAC selection, dnf/zypper updates,
/proc/net sockets, systemd aliases, RHEL service names, remediation and duplicates."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from conftest import FakeRunner, ok, systemctl_show, write_tree
from deb_sec_audit._utils import CommandResult
from deb_sec_audit.correlator import correlate
from deb_sec_audit.cve_scanner import CVEScanResult, PackageFinding, Vulnerability
from deb_sec_audit.drift import build_snapshot
from deb_sec_audit.hardening import (
    FAIL,
    PASS,
    SKIP,
    CheckResult,
    HardeningReport,
    ListeningSocket,
    ServiceSandbox,
    check_automatic_updates,
    check_dnf_automatic,
    check_firewall,
    check_mac,
    check_selinux,
    check_zypper_automatic,
    collect_proc_net_sockets,
    collect_services,
    parse_proc_net,
    run_hardening_audit,
    socket_owners,
)
from deb_sec_audit.remediate import generate_script
from deb_sec_audit.sarif import build_sarif
from test_sarif import assert_valid_sarif


def by_id(results: list[CheckResult]) -> dict[str, CheckResult]:
    return {r.control_id: r for r in results}


# ---------------------------------------------------------------- firewalld


def test_firewalld_running_passes() -> None:
    result = check_firewall(FakeRunner({("firewall-cmd", "--state"): ok("running\n")}))
    assert (result.status, result.actual) == (PASS, "firewalld: running")
    assert result.location == "/etc/firewalld/firewalld.conf"


def test_firewalld_not_running_fails() -> None:
    stopped = CommandResult(252, "not running\n", "")
    result = check_firewall(FakeRunner({("firewall-cmd", "--state"): stopped}))
    assert result.status == FAIL
    assert "firewalld: not running" in (result.actual or "")


# ---------------------------------------------------------------- SELinux and MAC selection


def selinux_tree(
    tmp_path: Path, enforce: str | None = "1", config: str | None = "SELINUX=enforcing\n"
) -> tuple[Path, Path]:
    sys_root = tmp_path / "sys"
    (sys_root / "fs").mkdir(parents=True, exist_ok=True)
    if enforce is not None:
        write_tree(sys_root, {"fs/selinux/enforce": f"{enforce}\n"})
    etc_root = tmp_path / "etc"
    if config is not None:
        write_tree(etc_root, {"selinux/config": f"# SELinux settings\n{config}"})
    return sys_root, etc_root


def test_selinux_enforcing_passes(tmp_path: Path) -> None:
    results = by_id(check_selinux(*selinux_tree(tmp_path)))
    assert {r.status for r in results.values()} == {PASS}
    assert results["selinux.config"].line == 2


def test_selinux_permissive_fails(tmp_path: Path) -> None:
    results = by_id(check_selinux(*selinux_tree(tmp_path, "0", "SELINUX=permissive\n")))
    assert results["selinux.enabled"].status == PASS
    assert (results["selinux.enforcing"].status, results["selinux.enforcing"].actual) == (
        FAIL,
        "0 (permissive)",
    )
    assert results["selinux.config"].actual == "SELINUX=permissive"


def test_selinux_disabled_fails(tmp_path: Path) -> None:
    results = by_id(check_selinux(*selinux_tree(tmp_path, None, "SELINUX=disabled\n")))
    assert results["selinux.enabled"].status == FAIL
    assert results["selinux.enforcing"].actual == "SELinux not enabled"


def test_selinux_without_sysfs_skips(tmp_path: Path) -> None:
    assert {r.status for r in check_selinux(tmp_path / "nowhere", tmp_path)} == {SKIP}


@pytest.mark.parametrize(
    ("lsm", "family", "expected_prefix"),
    [
        ("lockdown,capability,yama,selinux", "debian", "selinux."),
        ("lockdown,capability,yama,apparmor", "rhel", "apparmor."),
        (None, "rhel", "selinux."),
        (None, "debian", "apparmor."),
        ("capability,yama", "alpine", "mac.lsm"),
    ],
)
def test_mac_selection(tmp_path: Path, lsm: str | None, family: str, expected_prefix: str) -> None:
    sys_root, etc_root = selinux_tree(tmp_path)
    (sys_root / "module").mkdir(exist_ok=True)
    if lsm is not None:
        write_tree(sys_root, {"kernel/security/lsm": lsm})
    results = check_mac(sys_root, etc_root, runner=None, family=family)
    assert all(r.control_id.startswith(expected_prefix) for r in results)


def test_mac_lsm_states(tmp_path: Path) -> None:
    sys_root = tmp_path / "sys"
    sys_root.mkdir()
    assert check_mac(sys_root, tmp_path, None, "alpine")[0].status == SKIP  # list unreadable
    write_tree(sys_root, {"kernel/security/lsm": "capability,landlock,yama"})
    result = check_mac(sys_root, tmp_path, None, "alpine")[0]
    assert (result.control_id, result.status, result.actual) == (
        "mac.lsm",
        FAIL,
        "capability,landlock,yama",
    )


# ---------------------------------------------------------------- dnf / zypper updates

TIMERS = ("dnf-automatic-install.timer", "dnf-automatic.timer", "dnf5-automatic.timer")


def timer_runner(enabled: set[str], extra: dict | None = None) -> FakeRunner:
    responses: dict = {
        ("systemctl", "is-enabled", t): ok("enabled\n")
        if t in enabled
        else CommandResult(1, "disabled\n", "")
        for t in (*TIMERS, "transactional-update.timer")
    }
    responses.update(extra or {})
    return FakeRunner(responses)


def dnf_conf(tmp_path: Path, apply: str | None, dnf5: str | None = None) -> Path:
    files = {}
    if apply is not None:
        files["dnf/automatic.conf"] = (
            f"[commands]\nupgrade_type = default\napply_updates = {apply}\n"
        )
    if dnf5 is not None:
        files["dnf/dnf5-plugins/automatic.conf"] = f"[commands]\napply_updates = {dnf5}\n"
    return write_tree(tmp_path / "etc", files)


@pytest.mark.parametrize(
    ("enabled", "apply", "dnf5", "status"),
    [
        ({"dnf-automatic.timer"}, "yes", None, PASS),
        ({"dnf-automatic.timer"}, "no", None, FAIL),
        ({"dnf-automatic-install.timer"}, None, None, PASS),
        ({"dnf5-automatic.timer"}, "no", "yes", PASS),  # dnf5 drop-in overrides dnf4 file
        (set(), "yes", None, FAIL),
    ],
)
def test_dnf_automatic(
    tmp_path: Path, enabled: set[str], apply: str | None, dnf5: str | None, status: str
) -> None:
    result = check_dnf_automatic(dnf_conf(tmp_path, apply, dnf5), timer_runner(enabled))
    assert result.control_id == "dnf.automatic-updates"
    assert result.status == status


def test_dnf_automatic_evidence_and_skip(tmp_path: Path) -> None:
    etc = dnf_conf(tmp_path, "yes")
    result = check_dnf_automatic(etc, timer_runner({"dnf-automatic.timer"}))
    assert result.actual == "dnf-automatic.timer enabled; apply_updates=yes"
    assert result.evidence.endswith("dnf/automatic.conf:3")
    assert check_dnf_automatic(etc, FakeRunner({})).status == SKIP  # no systemctl


def test_zypper_automatic(tmp_path: Path) -> None:
    etc = write_tree(
        tmp_path / "etc", {"sysconfig/automatic_online_update": 'AOU_ENABLE_CRONJOB="true"\n'}
    )
    assert check_zypper_automatic(etc, timer_runner(set())).status == PASS
    off = write_tree(
        tmp_path / "off", {"sysconfig/automatic_online_update": 'AOU_ENABLE_CRONJOB="false"\n'}
    )
    assert check_zypper_automatic(off, timer_runner(set())).status == FAIL
    assert check_zypper_automatic(off, timer_runner({"transactional-update.timer"})).status == PASS
    assert check_zypper_automatic(tmp_path / "none", FakeRunner({})).status == SKIP


def test_update_dispatch_per_family(tmp_path: Path) -> None:
    assert check_automatic_updates("alpine")[0].control_id == "updates.automatic"
    assert check_automatic_updates("alpine")[0].status == SKIP
    rhel = check_automatic_updates("rhel", etc_root=tmp_path, runner=FakeRunner({}))
    assert [r.control_id for r in rhel] == ["dnf.automatic-updates"]
    suse = check_automatic_updates("suse", etc_root=tmp_path, runner=FakeRunner({}))
    assert [r.control_id for r in suse] == ["zypper.automatic-updates"]


# ---------------------------------------------------------------- /proc/net sockets

PROC_TCP = """\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1001 1 0
   1: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1002 1 0
   2: 0A02000A:0016 0B02000A:C350 01 00000000:00000000 02:000A7D8A 00000000     0        0 1003 4 0
"""
PROC_TCP6 = """\
  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000000000000:0016 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 2001 1 0
   1: 00000000000000000000000001000000:0050 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 2002 1 0
   2: 0000000000000000FFFF00000100007F:0035 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 2003 1 0
"""  # noqa: E501
PROC_UDP = """\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
  1: 3500007F:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000   101        0 3001 2 0 0
  2: 0A02000A:C351 08080808:0035 01 00000000:00000000 00:00000000 00000000     0        0 3002 2 0 0
"""  # noqa: E501


def test_parse_proc_net() -> None:
    assert parse_proc_net(PROC_TCP, "tcp") == [("0.0.0.0", 22, 1001), ("127.0.0.1", 8080, 1002)]
    assert parse_proc_net(PROC_TCP6, "tcp") == [
        ("::", 22, 2001),
        ("::1", 80, 2002),
        ("127.0.0.1", 53, 2003),  # IPv4-mapped address is unwrapped
    ]
    assert parse_proc_net(PROC_UDP, "udp") == [("127.0.0.53", 53, 3001)]


def test_collect_proc_net_sockets(tmp_path: Path) -> None:
    proc = write_tree(
        tmp_path / "proc", {"net/tcp": PROC_TCP, "net/tcp6": PROC_TCP6, "net/udp": PROC_UDP}
    )
    sockets = {s.key: s for s in collect_proc_net_sockets(proc) or []}
    assert sockets["tcp/0.0.0.0:22"].is_exposed
    assert sockets["tcp/[::1]:80"].is_loopback
    assert "udp/127.0.0.53:53" in sockets
    assert collect_proc_net_sockets(tmp_path / "missing") is None


@pytest.mark.skipif(os.name != "posix", reason="fd symlinks are POSIX-only")
def test_socket_owners_from_fd_links(tmp_path: Path) -> None:
    proc = write_tree(tmp_path / "proc", {"812/comm": "sshd\n", "net/tcp": PROC_TCP})
    (proc / "812" / "fd").mkdir()
    os.symlink("socket:[1001]", proc / "812" / "fd" / "3")
    assert socket_owners(proc) == {1001: ("sshd", 812)}
    sshd = next(s for s in collect_proc_net_sockets(proc) or [] if s.port == 22)
    assert (sshd.process, sshd.pid) == ("sshd", 812)


def test_audit_falls_back_to_proc_net(tmp_path: Path) -> None:
    proc = write_tree(tmp_path / "proc", {"net/tcp": PROC_TCP})
    report = run_hardening_audit(
        proc_root=proc,
        sys_root=tmp_path / "sys",
        etc_root=tmp_path / "etc",
        sshd_config=tmp_path / "sshd_config",
        apt_dir=tmp_path / "apt",
        suid_dirs=[],
        runner=FakeRunner({}),
        root=tmp_path,
    )
    assert report.sockets_available
    assert {s.port for s in report.sockets} == {22, 8080}
    assert "listening sockets read from /proc/net" in " ".join(report.notes)


# ---------------------------------------------------------------- systemd aliases


def test_systemd_aliases_collapse_to_canonical_unit() -> None:
    show = "Id=ssh.service\n" + systemctl_show(nnp="yes", protect_system="strict", pid=812)

    def runner(args):
        return (
            ok(show)
            if args[2] in {"ssh.service", "sshd.service"}
            else ok(systemctl_show(load="not-found", active="inactive"))
        )

    services = collect_services(runner)
    assert [s.unit for s in services or []] == ["ssh.service"]


# ---------------------------------------------------------------- RHEL-family end to end


def test_rhel_family_audit_uses_selinux_and_dnf(tmp_path: Path) -> None:
    sys_root, etc_root = selinux_tree(tmp_path)
    write_tree(etc_root, {"dnf/automatic.conf": "[commands]\napply_updates = yes\n"})
    report = run_hardening_audit(
        proc_root=tmp_path / "proc",
        sys_root=sys_root,
        etc_root=etc_root,
        sshd_config=tmp_path / "sshd_config",
        apt_dir=tmp_path / "apt",
        suid_dirs=[],
        runner=timer_runner({"dnf-automatic.timer"}),
        family="rhel",
        root=tmp_path,
    )
    ids = {c.control_id: c.status for c in report.checks}
    assert ids["selinux.enforcing"] == PASS
    assert ids["dnf.automatic-updates"] == PASS
    assert not any(cid.startswith(("apt.", "apparmor.")) for cid in ids)


def test_rhel_service_names_correlate() -> None:
    sshd = ServiceSandbox("sshd.service", "loaded", "active", 812, "yes", "strict", "yes", "yes")
    finding = PackageFinding(
        "openssh-server",
        "8.7p1-38.el9",
        "openssh",
        "8.7p1-38.el9",
        (Vulnerability("RHSA-2024:0001", "MEDIUM"),),
    )
    risk = correlate([finding], [ListeningSocket("tcp", "0.0.0.0", 22, "sshd", 812)], [sshd]).risks[
        0
    ]
    assert (risk.unit, risk.sandbox_level, risk.effective_risk) == (
        "sshd.service",
        "strict",
        "HIGH",
    )


def test_remediation_for_rhel_and_suse_findings() -> None:
    checks = [
        CheckResult("dnf.automatic-updates", "patching", "dnf", "x", "none", FAIL),
        CheckResult("zypper.automatic-updates", "patching", "zypper", "x", "none", FAIL),
        CheckResult("selinux.enforcing", "selinux", "SELinux enforcing", "1", "0", FAIL),
        CheckResult("ssh.PermitRootLogin", "ssh", "sshd PermitRootLogin", "no", "yes", FAIL),
    ]
    script = generate_script(checks)
    assert "run systemctl enable --now dnf-automatic.timer" in script
    assert "dnf5-plugin-automatic" in script
    assert "[zypper.automatic-updates]" in script and "[selinux.enforcing]" in script
    assert "unattended-upgrades" not in script  # APT section only for apt.* controls
    assert "if systemctl cat ssh.service >/dev/null 2>&1; then ssh_unit=ssh.service; fi" in script


# ---------------------------------------------------------------- duplicate package names


def test_multiple_installed_versions_stay_distinct() -> None:
    vuln = Vulnerability("RHSA-2024:0009", "HIGH", ("CVE-2024-0009",))
    findings = [
        PackageFinding("kernel-core", v, "kernel", v, (vuln,))
        for v in ("5.14.0-427.13.1.el9_4", "5.14.0-503.11.1.el9_5")
    ]
    cve = CVEScanResult(ecosystem="Rocky Linux:9", ecosystems=["Rocky Linux:9"], findings=findings)
    snapshot = build_snapshot(HardeningReport(), cve, hostname="host.example")
    assert sorted(snapshot["vulnerabilities"]) == [
        "kernel-core@5.14.0-427.13.1.el9_4::RHSA-2024:0009",
        "kernel-core@5.14.0-503.11.1.el9_5::RHSA-2024:0009",
    ]
    sarif = build_sarif(
        HardeningReport(),
        cve,
        correlate(findings, [], []),
        ecosystem="Rocky Linux:9",
        package_manager="rpm",
    )
    assert_valid_sarif(sarif)
    results = sarif["runs"][0]["results"]
    assert len(results) == 2
    uri = results[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    assert uri == "var/lib/rpm/rpmdb.sqlite"
