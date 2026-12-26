from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

import pytest
from typer.testing import CliRunner

from deb_sec_audit.cli import app
from deb_sec_audit.cve_scanner import CVEScanResult, PackageFinding, Vulnerability
from deb_sec_audit.drift import (
    SnapshotError,
    build_snapshot,
    diff_snapshots,
    dumps_snapshot,
    load_snapshot,
    save_snapshot,
)
from deb_sec_audit.hardening import (
    FAIL,
    PASS,
    SKIP,
    WAIVED,
    CheckResult,
    HardeningReport,
    ListeningSocket,
)
from deb_sec_audit.policy import DISABLED_EVIDENCE
from deb_sec_audit.remediate import _KEPT_SETTINGS, generate_script, write_script

FIXED_TIME = datetime(2024, 1, 1, tzinfo=UTC)


def make_report(
    *, ip_forward: str = "0", root_login: str = "no", sockets: list[ListeningSocket] | None = None
) -> HardeningReport:
    return HardeningReport(
        checks=[
            CheckResult(
                "sysctl.net.ipv4.ip_forward",
                "kernel",
                "IPv4 forwarding disabled",
                "0",
                ip_forward,
                PASS if ip_forward == "0" else FAIL,
            ),
            CheckResult(
                "ssh.PermitRootLogin",
                "ssh",
                "sshd PermitRootLogin",
                "no",
                root_login,
                PASS if root_login == "no" else FAIL,
            ),
        ],
        sockets=sockets if sockets is not None else [ListeningSocket("tcp", "0.0.0.0", 22, "sshd")],
    )


def make_cve(ids: list[str]) -> CVEScanResult:
    findings = []
    if ids:
        findings.append(
            PackageFinding(
                "libssl3",
                "3.0.2-1",
                "openssl",
                "3.0.2-1",
                tuple(Vulnerability(id=i, severity="HIGH", cves=(i,)) for i in ids),
            )
        )
    return CVEScanResult(ecosystem="Debian:12", packages_scanned=10, findings=findings)


def snap(report: HardeningReport, cve: CVEScanResult | None = None) -> dict:
    return build_snapshot(
        report, cve, hostname="host.example", ecosystem="Debian:12", generated_at=FIXED_TIME
    )


def test_snapshot_is_deterministic(tmp_path: Path) -> None:
    a = dumps_snapshot(snap(make_report(), make_cve(["CVE-2024-0001"])))
    b = dumps_snapshot(snap(make_report(), make_cve(["CVE-2024-0001"])))
    assert a == b
    data = json.loads(a)
    assert list(data) == sorted(data)
    assert data["cve_scanned"] is True
    assert "libssl3::CVE-2024-0001" in data["vulnerabilities"]


def test_identical_snapshots_no_drift() -> None:
    report = diff_snapshots(snap(make_report()), snap(make_report()))
    assert not report.has_drift


def test_detects_control_regression_and_ports() -> None:
    before = snap(make_report())
    after = snap(
        make_report(
            ip_forward="1",
            sockets=[
                ListeningSocket("tcp", "0.0.0.0", 22, "sshd"),
                ListeningSocket("tcp", "0.0.0.0", 8080, "python3"),
            ],
        )
    )
    report = diff_snapshots(before, after)
    assert report.has_drift
    [change] = report.control_changes
    assert change.control_id == "sysctl.net.ipv4.ip_forward"
    assert change.kind == "regressed"
    assert [p["key"] for p in report.opened_ports] == ["tcp/0.0.0.0:8080"]
    assert report.closed_ports == []


def test_detects_closed_ports_and_improvement() -> None:
    before = snap(make_report(root_login="yes"))
    after = snap(make_report(sockets=[]))
    report = diff_snapshots(before, after)
    assert report.control_changes[0].kind == "improved"
    assert [p["key"] for p in report.closed_ports] == ["tcp/0.0.0.0:22"]


def test_detects_new_and_patched_cves() -> None:
    before = snap(make_report(), make_cve(["CVE-2024-0001", "CVE-2024-0002"]))
    after = snap(make_report(), make_cve(["CVE-2024-0002", "CVE-2024-0003"]))
    report = diff_snapshots(before, after)
    assert [v["id"] for v in report.new_vulnerabilities] == ["CVE-2024-0003"]
    assert [v["id"] for v in report.patched_vulnerabilities] == ["CVE-2024-0001"]


def test_cve_diff_skipped_without_scan() -> None:
    before = snap(make_report(), None)
    after = snap(make_report(), make_cve(["CVE-2024-0001"]))
    report = diff_snapshots(before, after)
    assert not report.has_drift
    assert report.notes


def test_load_snapshot_validation(tmp_path: Path) -> None:
    bad = tmp_path / "bad.json"
    bad.write_text("{not json")
    with pytest.raises(SnapshotError):
        load_snapshot(bad)
    wrong = tmp_path / "wrong.json"
    wrong.write_text(json.dumps({"schema_version": 99}))
    with pytest.raises(SnapshotError):
        load_snapshot(wrong)
    with pytest.raises(SnapshotError):
        load_snapshot(tmp_path / "missing.json")


# ---------------------------------------------------------------- CLI diff exit codes


def test_cli_diff_exit_codes(tmp_path: Path) -> None:
    base, same, changed = tmp_path / "base.json", tmp_path / "same.json", tmp_path / "changed.json"
    save_snapshot(snap(make_report()), base)
    save_snapshot(snap(make_report()), same)
    save_snapshot(snap(make_report(root_login="yes")), changed)
    runner = CliRunner()

    clean = runner.invoke(app, ["diff", str(base), str(same)])
    assert clean.exit_code == 0, clean.output
    assert "No drift" in clean.output

    drift = runner.invoke(app, ["diff", str(base), str(changed), "--json"])
    assert drift.exit_code == 1
    payload = json.loads(drift.output)
    assert payload["drift"] is True
    assert payload["control_changes"][0]["control_id"] == "ssh.PermitRootLogin"

    missing = runner.invoke(app, ["diff", str(base), str(tmp_path / "nope.json")])
    assert missing.exit_code == 3


# ---------------------------------------------------------------- remediation


def test_remediation_script_content(tmp_path: Path) -> None:
    report = make_report(ip_forward="1", root_login="yes")
    script = generate_script(report.checks)
    assert script.startswith("#!/usr/bin/env bash")
    assert "set -euo pipefail" in script
    assert 'BACKUP_DIR="/var/backups/deb-sec-audit-${TIMESTAMP}"' in script
    assert "net.ipv4.ip_forward = 0" in script
    assert "PermitRootLogin no" in script
    assert "sshd -t" in script
    # backups must precede the writes they protect
    assert script.index("backup /etc/sysctl.d/") < script.index("write_file /etc/sysctl.d/")
    assert script == generate_script(report.checks)  # deterministic

    path = write_script(report.checks, tmp_path / "out" / "remediate.sh")
    assert "\r\n" not in path.read_text(encoding="utf-8")
    if os.name == "posix":
        assert (path.stat().st_mode & 0o777) == 0o750


def test_remediation_nothing_to_do() -> None:
    assert "No automatically remediable findings" in generate_script(make_report().checks)


def _sysctl_check(key: str, actual: str, expected: str = "0") -> CheckResult:
    status = PASS if actual == expected else FAIL
    return CheckResult(f"sysctl.{key}", "kernel", key, expected, actual, status)


def _sysctl_drop_in(script: str) -> list[str]:
    """The settings the script writes now (an earlier run's settings come before them)."""
    line = script.split("write_file /etc/sysctl.d/99-deb-sec-audit.conf", 1)[1]
    new = line.split("\n", 1)[0].rsplit("printf '\\n", 1)[1].rsplit("')", 1)[0]
    return new.split("\\n")


NO_REDIRECTS = [
    "net.ipv4.conf.all.accept_redirects = 0",
    "net.ipv4.conf.default.accept_redirects = 0",
]


@pytest.mark.parametrize("redirects", ["0", "1"])
@pytest.mark.parametrize("forward_first", [True, False])
def test_turning_forwarding_off_keeps_icmp_redirects_off(
    redirects: str, forward_first: bool
) -> None:
    # Linux accepts ICMP redirects again when ip_forward goes from 1 to 0 (a Docker
    # host), so the drop-in sets accept_redirects after ip_forward, even if it passed:
    # for "all" and for "default", which the interfaces follow.
    checks = [
        _sysctl_check("net.ipv4.ip_forward", "1"),
        _sysctl_check("net.ipv4.conf.all.accept_redirects", redirects),
    ]
    script = generate_script(checks if forward_first else checks[::-1])
    drop_in = _sysctl_drop_in(script)
    assert drop_in == ["net.ipv4.ip_forward = 0", *NO_REDIRECTS]
    assert "follow ip_forward" in script


def test_icmp_redirects_alone_need_no_forwarding_change() -> None:
    script = generate_script([_sysctl_check("net.ipv4.conf.all.accept_redirects", "1")])
    assert _sysctl_drop_in(script) == NO_REDIRECTS
    assert "ip_forward" not in script


@pytest.mark.parametrize(
    "left_alone",
    [
        CheckResult("sysctl.net.ipv4.conf.all.accept_redirects", "kernel", "r", "0", "1", WAIVED),
        CheckResult(
            "sysctl.net.ipv4.conf.all.accept_redirects",
            "kernel",
            "r",
            "0",
            "1",
            SKIP,
            evidence=DISABLED_EVIDENCE,
        ),
    ],
)
def test_icmp_redirects_the_policy_waived_or_switched_off_are_left_alone(
    left_alone: CheckResult,
) -> None:
    script = generate_script([_sysctl_check("net.ipv4.ip_forward", "1"), left_alone])
    assert _sysctl_drop_in(script) == ["net.ipv4.ip_forward = 0"]
    assert "accept_redirects is left as it is" in script


def test_a_waiver_for_icmp_redirects_counts_even_when_they_pass() -> None:
    # A Docker host: forwarding on, so "all" is 0 and the check passes, and the waiver
    # does not change its status. The fix script must still leave redirects alone.
    checks = [
        _sysctl_check("net.ipv4.ip_forward", "1"),
        _sysctl_check("net.ipv4.conf.all.accept_redirects", "0"),
    ]
    script = generate_script(checks, left_alone={"sysctl.net.ipv4.conf.all.accept_redirects"})
    assert _sysctl_drop_in(script) == ["net.ipv4.ip_forward = 0"]
    assert "accept_redirects is left as it is" in script
    # An earlier run's lines for it are dropped from the file, so it no longer sets them.
    assert (
        "kept_settings /etc/sysctl.d/99-deb-sec-audit.conf sysctl net.ipv4.ip_forward "
        "net.ipv4.conf.all.accept_redirects net.ipv4.conf.default.accept_redirects;"
    ) in script


def test_an_earlier_fix_the_policy_now_waives_is_dropped_from_the_drop_ins() -> None:
    # ip_forward = 0 from an earlier run must not come back on a host that now needs
    # forwarding (Docker) and waived it; the same for an SSH setting.
    checks = [
        CheckResult("sysctl.net.ipv4.ip_forward", "kernel", "f", "0", "1", WAIVED),
        _sysctl_check("fs.suid_dumpable", "1"),
        CheckResult("ssh.PasswordAuthentication", "ssh", "sshd", "no", "yes", WAIVED),
        CheckResult("ssh.MaxAuthTries", "ssh", "sshd", "4", "6", FAIL),
    ]
    script = generate_script(checks)
    assert _sysctl_drop_in(script) == ["fs.suid_dumpable = 0"]
    assert (
        "kept_settings /etc/sysctl.d/99-deb-sec-audit.conf sysctl fs.suid_dumpable "
        "net.ipv4.ip_forward;"
    ) in script
    assert (
        "kept_settings /etc/ssh/sshd_config.d/00-deb-sec-audit.conf ssh maxauthtries "
        "passwordauthentication)"
    ) in script


def test_ssh_fix_prepares_sshd_and_reloads_only_a_running_one() -> None:
    root_login = CheckResult("ssh.PermitRootLogin", "ssh", "sshd", "no", "yes", FAIL)
    script = generate_script([root_login])
    # Ubuntu can start sshd from a socket: sshd -t needs /run/sshd, which may not exist.
    # If it cannot be made, the script goes on, so that sshd -t can put the backup back.
    mkdir = 'mkdir -p -m 0755 /run/sshd || log "WARNING: could not create /run/sshd"'
    assert script.index(mkdir) < script.index("if ! sshd -t; then")
    # systemctl is used only where systemd runs; any other running sshd needs a restart.
    reload = script.index('if systemctl is-active --quiet "${ssh_unit}"; then')
    assert script.index("[[ -d /run/systemd/system ]]") < reload
    assert "elif pgrep -x sshd >/dev/null 2>&1; then" in script
    assert "restart it by hand to use the new settings" in script
    assert "sshd is not running: it reads the new settings when it starts" in script
    mac = generate_script([root_login], system="darwin")
    assert "/run/sshd" not in mac and "systemctl" not in mac


def test_rewritten_drop_ins_keep_what_an_earlier_run_wrote() -> None:
    checks = [
        _sysctl_check("net.ipv4.ip_forward", "1"),
        CheckResult("ssh.MaxAuthTries", "ssh", "sshd", "4", "6", FAIL),
    ]
    script = generate_script(checks)
    assert (
        "kept_settings /etc/sysctl.d/99-deb-sec-audit.conf sysctl net.ipv4.ip_forward "
        "net.ipv4.conf.all.accept_redirects net.ipv4.conf.default.accept_redirects;"
    ) in script
    assert "kept_settings /etc/ssh/sshd_config.d/00-deb-sec-audit.conf ssh maxauthtries)" in script


def _bash() -> str | None:
    if sys.platform == "win32":  # avoid the WSL launcher in System32
        git_bash = Path(
            os.environ.get("PROGRAMFILES", r"C:\Program Files"), "Git", "bin", "bash.exe"
        )
        return str(git_bash) if git_bash.exists() else None
    if sys.platform == "darwin":
        return "/bin/bash"  # bash 3.2, as shipped with macOS
    return shutil.which("bash")


@pytest.mark.skipif(_bash() is None, reason="bash not available")
def test_kept_settings_leaves_out_the_keys_being_set(tmp_path: Path) -> None:
    (tmp_path / "sysctl.conf").write_text(
        "# Managed by deb-sec-audit\nkernel.yama.ptrace_scope = 1\nnet/ipv4/ip_forward=1\n"
        "-fs.suid_dumpable = 0\n; a note\n\n",
        encoding="utf-8",
        newline="\n",
    )
    (tmp_path / "ssh.conf").write_text(
        "# Managed by deb-sec-audit\nPermitRootLogin no\nmaxauthtries=6\n"
        "Match User backup\n    PasswordAuthentication yes\n    MaxAuthTries 10\n",
        encoding="utf-8",
        newline="\n",
    )
    program = "\n".join(
        [
            "set -euo pipefail",
            _KEPT_SETTINGS,
            r'''printf '[%s]\n' "$(kept_settings sysctl.conf sysctl net.ipv4.ip_forward x.y)"''',
            # A Match block is kept whole, even the keys being set (they apply only there).
            r"""printf '[%s]\n' "$(kept_settings ssh.conf ssh """
            r'''MaxAuthTries PasswordAuthentication)"''',
            r'''printf '[%s]\n' "$(kept_settings missing.conf ssh MaxAuthTries)"''',
        ]
    )
    bash = _bash()
    assert bash is not None
    run = subprocess.run(
        [bash, "-s"],
        input=program,
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert run.returncode == 0, run.stderr
    assert run.stdout.split("\n")[:-1] == [
        "[",
        "kernel.yama.ptrace_scope = 1",
        "-fs.suid_dumpable = 0]",
        "[",
        "PermitRootLogin no",
        "Match User backup",
        "    PasswordAuthentication yes",
        "    MaxAuthTries 10]",
        "[]",
    ]


@pytest.mark.skipif(_bash() is None, reason="bash not available")
def test_linux_script_is_valid_bash_and_dry_runs() -> None:
    checks = [
        _sysctl_check("net.ipv4.ip_forward", "1"),
        _sysctl_check("net.ipv4.conf.all.accept_redirects", "1"),
        CheckResult("ssh.PermitRootLogin", "ssh", "sshd", "no", "yes", FAIL),
    ]
    script = generate_script(checks)
    bash = _bash()
    assert bash is not None
    syntax = subprocess.run(
        [bash, "-n"], input=script, capture_output=True, text=True, timeout=60, check=False
    )
    assert syntax.returncode == 0, syntax.stderr
    dry = subprocess.run(
        [bash, "-s"], input=script, capture_output=True, text=True, timeout=60, check=False
    )
    assert dry.returncode == 0, dry.stdout + dry.stderr
    assert "dry-run: would write /etc/sysctl.d/99-deb-sec-audit.conf:" in dry.stdout
    written = dry.stdout.split("99-deb-sec-audit.conf:\n", 1)[1]
    lines = [line.removeprefix("    | ") for line in written.split("\n")]
    start = lines.index("net.ipv4.ip_forward = 0")
    assert lines[start : start + 3] == ["net.ipv4.ip_forward = 0", *NO_REDIRECTS]


@pytest.mark.skipif(_bash() is None, reason="bash not available")
def test_a_dry_run_goes_on_when_it_cannot_read_sshd_config(tmp_path: Path) -> None:
    # Fedora and RHEL let only root read sshd_config; here the file cannot be opened.
    root_login = CheckResult("ssh.PermitRootLogin", "ssh", "sshd", "no", "yes", FAIL)
    script = generate_script([root_login]).replace("/etc/ssh/sshd_config", "./sshd_config")
    script = script.replace("' ./sshd_config)\"", "' ./unreadable)\"")
    assert "./unreadable" in script
    (tmp_path / "sshd_config").write_text("PermitRootLogin yes\n", encoding="utf-8")
    bash = _bash()
    assert bash is not None
    dry = subprocess.run(
        [bash, "-s"],
        input=script,
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert dry.returncode == 0, dry.stdout + dry.stderr
    assert "WARNING: cannot read ./sshd_config: run the script with sudo" in dry.stdout
    assert 'log "done"' not in dry.stdout and "[deb-sec-audit] done" in dry.stdout
