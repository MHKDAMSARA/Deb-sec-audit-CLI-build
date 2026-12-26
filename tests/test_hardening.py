from __future__ import annotations

import os
import stat
from pathlib import Path

import pytest

from conftest import SS_OUTPUT, FakeRunner, ok, systemctl_show, write_tree
from deb_sec_audit._utils import CommandResult
from deb_sec_audit.hardening import (
    FAIL,
    PASS,
    SKIP,
    CheckResult,
    check_firewall,
    check_services,
    check_sshd,
    check_suid,
    check_sysctl,
    collect_services,
    compute_score,
    parse_ss_output,
    parse_sshd_config,
    parse_sshd_directives,
    parse_systemctl_show,
    run_hardening_audit,
    sshd_effective_config,
)

HARDENED_SYSCTL = {
    "kernel.randomize_va_space": "2",
    "kernel.yama.ptrace_scope": "1",
    "net.ipv4.ip_forward": "0",
    "net.ipv4.conf.all.accept_redirects": "0",
    "net.ipv4.tcp_syncookies": "1",
    "net.ipv4.conf.all.rp_filter": "1",
    "fs.suid_dumpable": "0",
}


def by_id(results: list[CheckResult]) -> dict[str, CheckResult]:
    return {r.control_id: r for r in results}


# ---------------------------------------------------------------- sysctl


def test_sysctl_all_pass(make_proc) -> None:
    results = check_sysctl(make_proc(HARDENED_SYSCTL))
    assert len(results) == 7
    assert all(r.status == PASS for r in results)


def test_sysctl_failures_and_missing(make_proc) -> None:
    values = dict(HARDENED_SYSCTL)
    values["net.ipv4.ip_forward"] = "1"
    values["kernel.randomize_va_space"] = "0"
    del values["kernel.yama.ptrace_scope"]
    results = by_id(check_sysctl(make_proc(values)))
    assert results["sysctl.net.ipv4.ip_forward"].status == FAIL
    assert results["sysctl.net.ipv4.ip_forward"].actual == "1"
    assert results["sysctl.kernel.randomize_va_space"].status == FAIL
    assert results["sysctl.kernel.yama.ptrace_scope"].status == SKIP
    assert results["sysctl.fs.suid_dumpable"].status == PASS


def test_sysctl_stricter_ptrace_scope_passes(make_proc) -> None:
    values = dict(HARDENED_SYSCTL, **{"kernel.yama.ptrace_scope": "2"})
    assert by_id(check_sysctl(make_proc(values)))["sysctl.kernel.yama.ptrace_scope"].status == PASS


def test_sysctl_missing_proc_root_skips(tmp_path: Path) -> None:
    results = check_sysctl(tmp_path / "does-not-exist")
    assert all(r.status == SKIP for r in results)


@pytest.mark.parametrize(
    ("forward", "default", "status"),
    [
        ("0", "1", FAIL),  # forwarding off: interfaces that follow "default" accept them
        ("0", "0", PASS),
        ("1", "1", PASS),  # forwarding on: "all" = 0 is enough
        ("0", None, PASS),  # not readable: only "all" counts
    ],
)
def test_icmp_redirects_check_the_value_interfaces_follow(
    make_proc, forward: str, default: str | None, status: str
) -> None:
    values = dict(HARDENED_SYSCTL, **{"net.ipv4.ip_forward": forward})
    if default is not None:
        values["net.ipv4.conf.default.accept_redirects"] = default
    check = by_id(check_sysctl(make_proc(values)))["sysctl.net.ipv4.conf.all.accept_redirects"]
    assert check.status == status
    if status == FAIL:
        assert check.actual == "0 (default: 1)"
        assert check.evidence.endswith("/net/ipv4/conf/default/accept_redirects")
    else:
        assert check.actual == "0"
    assert "net.ipv4.conf.default.accept_redirects=0" in check.remediation


def test_the_forwarding_hint_turns_icmp_redirects_off_again(make_proc) -> None:
    # Turning forwarding off makes the kernel accept ICMP redirects again.
    checks = by_id(check_sysctl(make_proc(HARDENED_SYSCTL)))
    hint = checks["sysctl.net.ipv4.ip_forward"].remediation
    order = [
        hint.index("net.ipv4.ip_forward=0"),
        hint.index("net.ipv4.conf.all.accept_redirects=0"),
        hint.index("net.ipv4.conf.default.accept_redirects=0"),
    ]
    assert order == sorted(order)
    assert checks["sysctl.fs.suid_dumpable"].remediation == (
        "sysctl -w fs.suid_dumpable=0 (persist in /etc/sysctl.d/99-deb-sec-audit.conf)"
    )


# ---------------------------------------------------------------- sshd


def test_sshd_hardened_config(tmp_path: Path) -> None:
    cfg = tmp_path / "sshd_config"
    cfg.write_text(
        "# generic test config\n"
        "PermitRootLogin no\n"
        "PasswordAuthentication no\n"
        "X11Forwarding no\n"
        "PermitEmptyPasswords no\n"
        "MaxAuthTries 3\n"
        "ClientAliveInterval 300\n"
    )
    assert all(r.status == PASS for r in check_sshd(cfg))


def test_sshd_defaults_apply_when_absent(tmp_path: Path) -> None:
    cfg = tmp_path / "sshd_config"
    cfg.write_text("Port 22\n")
    results = by_id(check_sshd(cfg))
    assert results["ssh.PermitRootLogin"].status == FAIL
    assert results["ssh.PermitRootLogin"].actual == "prohibit-password (default)"
    assert results["ssh.PasswordAuthentication"].status == FAIL
    assert results["ssh.MaxAuthTries"].status == FAIL
    assert results["ssh.ClientAliveInterval"].status == FAIL
    assert results["ssh.PermitEmptyPasswords"].status == PASS
    assert results["ssh.X11Forwarding"].status == PASS


def test_sshd_first_value_wins_and_case_insensitive(tmp_path: Path) -> None:
    cfg = tmp_path / "sshd_config"
    cfg.write_text("permitrootlogin no\nPermitRootLogin yes\nmaxauthtries=4\n")
    parsed = parse_sshd_config(cfg)
    assert parsed["permitrootlogin"] == "no"
    assert parsed["maxauthtries"] == "4"


def test_sshd_include_dropins_take_precedence(tmp_path: Path) -> None:
    dropins = tmp_path / "sshd_config.d"
    dropins.mkdir()
    (dropins / "10-hardening.conf").write_text("PasswordAuthentication no\nX11Forwarding no\n")
    (dropins / "50-cloud.conf").write_text("PasswordAuthentication yes\n")
    (dropins / "ignored.txt").write_text("PermitRootLogin yes\n")
    cfg = tmp_path / "sshd_config"
    cfg.write_text(
        "Include sshd_config.d/*.conf\n"
        "PasswordAuthentication yes\n"
        "X11Forwarding yes\n"
        "PermitRootLogin no\n"
    )
    parsed = parse_sshd_config(cfg)
    assert parsed["passwordauthentication"] == "no"
    assert parsed["x11forwarding"] == "no"
    assert parsed["permitrootlogin"] == "no"


def test_sshd_match_block_not_global(tmp_path: Path) -> None:
    cfg = tmp_path / "sshd_config"
    cfg.write_text("PermitRootLogin no\nMatch User backup\n    PasswordAuthentication no\n")
    parsed = parse_sshd_config(cfg)
    assert "passwordauthentication" not in parsed


def test_sshd_missing_file_skips(tmp_path: Path) -> None:
    results = check_sshd(tmp_path / "missing")
    assert len(results) == 6
    assert all(r.status == SKIP for r in results)


# ---------------------------------------------------------------- firewall


def test_firewall_ufw_active() -> None:
    runner = FakeRunner({("ufw", "status"): ok("Status: active\n\nTo Action From\n")})
    assert check_firewall(runner).status == PASS


def test_firewall_ufw_inactive_nft_with_input_hook() -> None:
    nft = "table inet filter {\n chain input {\n  type filter hook input priority 0;\n }\n}\n"
    runner = FakeRunner({("ufw", "status"): ok("Status: inactive\n"), ("nft",): ok(nft)})
    assert check_firewall(runner).status == PASS


def test_firewall_inactive_fails() -> None:
    runner = FakeRunner({("ufw", "status"): ok("Status: inactive\n"), ("nft",): ok("")})
    result = check_firewall(runner)
    assert result.status == FAIL
    assert "inactive" in (result.actual or "")


def test_firewall_missing_binaries_skips() -> None:
    assert check_firewall(FakeRunner({})).status == SKIP


def test_firewall_permission_denied_skips() -> None:
    denied = CommandResult(1, "", "ERROR: You need to be root to run this script")
    runner = FakeRunner({("ufw", "status"): denied, ("nft",): CommandResult(1, "", "denied")})
    assert check_firewall(runner).status == SKIP


# ---------------------------------------------------------------- SUID


@pytest.mark.skipif(os.name != "posix", reason="SUID bits are POSIX-only")
def test_suid_scan_flags_unexpected(tmp_path: Path) -> None:
    bindir = tmp_path / "bin"
    bindir.mkdir()
    for name, mode in (("sudo", 0o4755), ("backdoor", 0o4755), ("ls", 0o755), ("wall", 0o2755)):
        path = bindir / name
        path.write_text("#!/bin/sh\n")
        os.chmod(path, mode)
    assert (bindir / "backdoor").stat().st_mode & stat.S_ISUID
    result, unexpected = check_suid([bindir])
    assert result.status == FAIL
    assert [Path(p).name for p in unexpected] == ["backdoor"]


def test_suid_missing_dirs_skip(tmp_path: Path) -> None:
    result, unexpected = check_suid([tmp_path / "nope"])
    assert result.status == SKIP
    assert unexpected == []


# ---------------------------------------------------------------- sockets


def test_parse_ss_output() -> None:
    sockets = parse_ss_output(SS_OUTPUT)
    keys = {s.key: s for s in sockets}
    assert "tcp/0.0.0.0:22" in keys
    assert "tcp/[::]:22" in keys
    assert keys["tcp/0.0.0.0:22"].process == "sshd"
    assert keys["tcp/0.0.0.0:22"].pid == 812
    assert keys["tcp/0.0.0.0:22"].is_exposed
    assert keys["tcp/127.0.0.1:6379"].is_loopback
    assert keys["tcp/[::1]:5432"].is_loopback
    assert keys["udp/127.0.0.53:53"].is_loopback  # interface scope stripped
    assert keys["tcp/192.0.2.10:80"].process == "nginx"
    assert keys["tcp/0.0.0.0:9100"].process is None  # '*' normalised, no process column
    assert sockets == parse_ss_output(SS_OUTPUT)  # deterministic ordering


# ---------------------------------------------------------------- systemd


def test_parse_systemctl_show_sandboxed() -> None:
    svc = parse_systemctl_show(
        "nginx.service",
        systemctl_show(
            nnp="yes", protect_system="strict", protect_home="yes", private_tmp="yes", pid=1001
        ),
    )
    assert svc.sandboxed
    assert svc.main_pid == 1001
    assert all(c.status == PASS for c in check_services([svc]))


def test_systemd_unsandboxed_fails_controls() -> None:
    svc = parse_systemctl_show("ssh.service", systemctl_show())
    assert not svc.sandboxed
    results = check_services([svc])
    assert len(results) == 4
    assert all(r.status == FAIL for r in results)


def test_collect_services_filters_inactive() -> None:
    def runner(args):
        unit = args[2]
        if unit == "ssh.service":
            return ok(systemctl_show(pid=812))
        if unit == "nginx.service":
            return ok(systemctl_show(active="inactive"))
        return ok(systemctl_show(load="not-found", active="inactive"))

    services = collect_services(runner)
    assert services is not None
    assert [s.unit for s in services] == ["ssh.service"]


def test_collect_services_no_systemctl() -> None:
    assert collect_services(FakeRunner({})) is None


# ---------------------------------------------------------------- scoring / orchestration


def test_compute_score_ignores_skips() -> None:
    def mk(status: str) -> CheckResult:
        return CheckResult("x", "c", "t", "e", "a", status)

    assert compute_score([mk(PASS), mk(PASS), mk(FAIL), mk(SKIP)]) == pytest.approx(66.7)
    assert compute_score([mk(SKIP)]) is None


def test_run_hardening_audit_degrades_gracefully(tmp_path: Path) -> None:
    report = run_hardening_audit(
        proc_root=tmp_path / "proc",
        sys_root=tmp_path / "sys",
        sshd_config=tmp_path / "sshd_config",
        apt_dir=tmp_path / "apt",
        suid_dirs=[tmp_path / "bin"],
        runner=FakeRunner({}),
        root=tmp_path,
    )
    assert report.score is None
    assert report.skipped == len(report.checks)
    assert report.sockets == []
    assert not report.systemd_available
    assert any("ss unavailable" in n for n in report.notes)
    assert any("systemctl unavailable" in n for n in report.notes)


def test_run_hardening_audit_full(make_proc, tmp_path: Path) -> None:
    cfg = tmp_path / "sshd_config"
    cfg.write_text(
        "PermitRootLogin no\nPasswordAuthentication no\nMaxAuthTries 4\nClientAliveInterval 60\n"
    )

    def runner(args):
        if args[0] == "ss":
            return ok(SS_OUTPUT)
        if args[0] == "ufw":
            return ok("Status: active\n")
        if args[0] == "systemctl":
            if args[2] == "ssh.service":
                return ok(systemctl_show(pid=812))
            return ok(systemctl_show(load="not-found", active="inactive"))
        return None

    report = run_hardening_audit(
        proc_root=make_proc(HARDENED_SYSCTL),
        sys_root=tmp_path / "sys",
        sshd_config=cfg,
        apt_dir=tmp_path / "apt",
        suid_dirs=[tmp_path / "none"],
        runner=runner,
        root=tmp_path,
    )
    assert report.systemd_available
    assert [s.unit for s in report.services] == ["ssh.service"]
    # 7 sysctl + 6 ssh + firewall pass; 4 systemd controls fail -> 14/18
    assert report.passed == 14
    assert report.failed == 4
    assert report.score == pytest.approx(77.8)
    assert report.category_pass_ratio("kernel") == 1.0
    assert report.category_pass_ratio("systemd") == 0.0
    assert report.category_pass_ratio("apparmor") is None  # all skipped
    assert any("sshd -T unavailable" in n for n in report.notes)


# ---------------------------------------------------------------- OpenSSH precedence


def test_sshd_first_match_wins_with_provenance(tmp_path: Path) -> None:
    write_tree(
        tmp_path,
        {
            "sshd_config.d/10-hardening.conf": "# hardening\nPasswordAuthentication no\n",
            "sshd_config.d/50-cloud.conf": "PasswordAuthentication yes\nX11Forwarding yes\n",
            "sshd_config": "Include sshd_config.d/*.conf\nX11Forwarding no\nPermitRootLogin no\n",
        },
    )
    directives = parse_sshd_directives(tmp_path / "sshd_config")
    assert directives["passwordauthentication"].value == "no"
    assert directives["passwordauthentication"].path.endswith("sshd_config.d/10-hardening.conf")
    assert directives["passwordauthentication"].line == 2
    assert directives["x11forwarding"].value == "yes"  # 50-cloud.conf is read before line 2
    assert directives["permitrootlogin"].where.endswith("sshd_config:3")

    results = {r.control_id: r for r in check_sshd(tmp_path / "sshd_config")}
    x11 = results["ssh.X11Forwarding"]
    assert x11.status == FAIL
    assert x11.evidence.endswith("sshd_config.d/50-cloud.conf:2")
    assert x11.line == 2
    assert results["ssh.MaxAuthTries"].evidence.startswith("keyword not set")


def test_sshd_match_inside_include_only_affects_that_file(tmp_path: Path) -> None:
    # OpenSSH restores the global context after an Included file ends.
    write_tree(
        tmp_path,
        {
            "sshd_config.d/10-match.conf": "Match User backup\nPermitRootLogin yes\n",
            "sshd_config": "Include sshd_config.d/*.conf\nPermitRootLogin no\n",
        },
    )
    assert parse_sshd_config(tmp_path / "sshd_config")["permitrootlogin"] == "no"


def test_sshd_trailing_comment_and_quotes(tmp_path: Path) -> None:
    cfg = tmp_path / "sshd_config"
    cfg.write_text('PermitRootLogin no # comment\nBanner "/etc/issue.net"\n')
    parsed = parse_sshd_config(cfg)
    assert parsed["permitrootlogin"] == "no"
    assert parsed["banner"] == "/etc/issue.net"


SSHD_T_OUTPUT = """\
port 22
permitrootlogin without-password
passwordauthentication no
x11forwarding no
permitemptypasswords no
maxauthtries 3
clientaliveinterval 300
"""


def test_sshd_t_effective_config_preferred(tmp_path: Path) -> None:
    cfg = tmp_path / "sshd_config"
    cfg.write_text("PasswordAuthentication no\nMaxAuthTries 6\n")
    runner = FakeRunner({("sshd", "-T"): ok(SSHD_T_OUTPUT)})
    results = {r.control_id: r for r in check_sshd(cfg, runner=runner)}
    assert ("sshd", "-T", "-f", str(cfg)) in runner.calls
    pw = results["ssh.PasswordAuthentication"]
    assert pw.status == PASS and pw.actual == "no"
    assert pw.evidence.startswith("sshd -T (effective); set at")
    # effective value disagrees with the static parse -> effective wins, both reported
    tries = results["ssh.MaxAuthTries"]
    assert tries.status == PASS and tries.actual == "3"
    assert "static parse found '6'" in tries.evidence
    # legacy spelling normalised; unset keyword reported as default
    assert results["ssh.PermitRootLogin"].actual == "prohibit-password (default)"


def test_sshd_t_not_permitted_falls_back_to_static(tmp_path: Path) -> None:
    cfg = tmp_path / "sshd_config"
    cfg.write_text("PermitRootLogin no\n")
    denied = CommandResult(1, "", "sshd: no hostkeys available -- exiting.")
    runner = FakeRunner({("sshd", "-T"): denied})
    assert sshd_effective_config(runner, cfg) is None
    result = {r.control_id: r for r in check_sshd(cfg, runner=runner)}["ssh.PermitRootLogin"]
    assert result.status == PASS
    assert result.evidence.endswith("sshd_config:1")


def test_sshd_t_tries_usr_sbin_when_not_on_path(tmp_path: Path) -> None:
    cfg = tmp_path / "sshd_config"
    cfg.write_text("")
    runner = FakeRunner({("/usr/sbin/sshd", "-T"): ok(SSHD_T_OUTPUT)})
    effective = sshd_effective_config(runner, cfg)
    assert effective is not None and effective["maxauthtries"] == "3"


# ---------------------------------------------------------------- systemd sandbox levels


@pytest.mark.parametrize(
    ("props", "level"),
    [
        ({"nnp": "yes", "protect_system": "strict"}, "strict"),
        ({"nnp": "yes", "protect_system": "full"}, "strict"),
        ({"nnp": "yes"}, "partial"),
        ({"private_tmp": "yes"}, "partial"),
        ({"protect_system": "yes"}, "partial"),
        ({}, "none"),
    ],
)
def test_sandbox_levels(props: dict[str, str], level: str) -> None:
    svc = parse_systemctl_show("nginx.service", systemctl_show(**props))
    assert svc.sandbox_level == level


def test_fragment_path_used_as_location() -> None:
    svc = parse_systemctl_show(
        "nginx.service", systemctl_show(fragment="/usr/lib/systemd/system/nginx.service")
    )
    assert svc.fragment_path == "/usr/lib/systemd/system/nginx.service"
    assert {c.location for c in check_services([svc])} == {svc.fragment_path}
