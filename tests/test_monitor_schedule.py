"""Scheduled monitoring, the schedule installers and the policy/HTML CLI options."""

from __future__ import annotations

import json
import os
import shlex
import shutil
import subprocess
import sys
from datetime import date
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

import test_os_cve
import test_windows
from conftest import FakeRunner, ok
from deb_sec_audit import cli as cli_module
from deb_sec_audit._utils import CommandResult
from deb_sec_audit.cli import app
from deb_sec_audit.hardening import HardeningReport
from deb_sec_audit.monitor import RunSummary, log_to_os, record_run, rotate
from deb_sec_audit.remediate_windows import PROTECT_FOLDER, generate_powershell_script, quote
from deb_sec_audit.schedule import (
    LAUNCHD_LABEL,
    UNIT,
    ScheduleError,
    _windows_arguments,
    generate,
    monitor_command,
    parse_time,
)
from deb_sec_audit.windows_cve import scan_windows

STATE = "/var/lib/deb sec audit"  # a space, so quoting is exercised
ARGV = monitor_command(["/opt/venv/bin/python", "-m", "deb_sec_audit"], STATE, "/etc/dsa/org.toml")


def summary(**values: Any) -> RunSummary:
    base: dict[str, Any] = {
        "time": "t",
        "score": 90.0,
        "failed": 1,
        "waived": 0,
        "open_cves": 0,
        "exploited": 0,
        "critical": 0,
        "max_r_eff": None,
    }
    base.update(values)
    return RunSummary(**base)


# --------------------------------------------------------------------------------------
# record_run, rotation and the OS log
# --------------------------------------------------------------------------------------


def make_report(stamp: str, score: float = 90.0) -> dict[str, Any]:
    return {
        "generated_at": stamp,
        "hardening": {"score": score, "failed": 1, "waived": 0},
        "cve": {"unique_cves": 3, "exploited_cves": ["CVE-2026-0002"]},
        "correlation": {"counts": {"CRITICAL": 1}, "max_effective_score": 9.5},
    }


def snapshot(status: str = "PASS") -> dict[str, Any]:
    return {
        "schema_version": 1,
        "score": 90.0,
        "cve_scanned": True,
        "controls": {"win.rdp.nla": {"status": status, "actual": "on", "expected": "on"}},
        "listening": {},
        "vulnerabilities": {},
    }


SARIF = {"$schema": "x", "version": "2.1.0", "runs": []}


def test_first_run_creates_the_baseline_then_runs_are_diffed(tmp_path: Path) -> None:
    state = tmp_path / "state"
    first = record_run(
        state, make_report("2026-12-01T03:00:00+00:00"), snapshot(), SARIF, "<html>1</html>"
    )
    assert first.baseline_created and first.drift is None
    assert first.message().endswith("baseline created")
    same = record_run(
        state, make_report("2026-12-02T03:00:00+00:00"), snapshot(), SARIF, "<html>2</html>"
    )
    assert same.drift is False and same.message().endswith("no drift")
    changed = record_run(
        state, make_report("2026-12-03T03:00:00+00:00"), snapshot("FAIL"), SARIF, "<html>3</html>"
    )
    assert changed.drift is True and changed.drift_counts["controls"] == 1
    assert "DRIFT: controls 1" in changed.message()

    assert (state / "latest.html").read_text(encoding="utf-8") == "<html>3</html>"
    assert json.loads((state / "latest.json").read_text(encoding="utf-8"))[
        "generated_at"
    ].startswith("2026-12-03")
    lines = [json.loads(x) for x in (state / "history.jsonl").read_text("utf-8").splitlines()]
    assert [x["baseline_created"] for x in lines] == [True, False, False]
    assert lines[-1]["report"] == "reports/20261203T030000Z.json"
    assert lines[-1]["exploited"] == 1 and lines[-1]["critical"] == 1
    drift = json.loads((state / "reports" / "20261203T030000Z.drift.json").read_text("utf-8"))
    assert drift["drift"] is True


def test_damaged_baseline_is_an_error_not_replaced(tmp_path: Path) -> None:
    from deb_sec_audit.drift import SnapshotError

    state = tmp_path / "state"
    state.mkdir()
    (state / "baseline.json").write_text("not json", encoding="utf-8")
    with pytest.raises(SnapshotError):
        record_run(state, make_report("2026-12-01T03:00:00+00:00"), snapshot(), SARIF, "x")
    assert (state / "baseline.json").read_text(encoding="utf-8") == "not json"


def test_rotation_keeps_the_newest_runs(tmp_path: Path) -> None:
    state = tmp_path / "state"
    for day in range(1, 6):
        record_run(
            state,
            make_report(f"2026-12-0{day}T03:00:00+00:00"),
            snapshot(),
            SARIF,
            "x",
            keep=2,
        )
    stamps = sorted({p.name.split(".")[0] for p in (state / "reports").iterdir()})
    assert stamps == ["20261204T030000Z", "20261205T030000Z"]
    assert len((state / "history.jsonl").read_text("utf-8").splitlines()) == 5  # history stays
    assert rotate(state / "reports", 1) == ["20261204T030000Z"]


def test_rotation_deletes_only_the_files_of_old_runs(tmp_path: Path) -> None:
    reports = tmp_path / "reports"
    reports.mkdir()
    names = [
        "20261201T030000Z.json",
        "20261201T030000Z.drift.json",
        "20261201T030000Z.bak",
        "20261202T030000Z.json",
        "notes.json",
        "keep-me.txt",
    ]
    for name in names:
        (reports / name).write_text("x", encoding="utf-8")
    outside = tmp_path / "precious.html"
    outside.write_text("keep", encoding="utf-8")
    if sys.platform != "win32":  # creating symbolic links needs a privilege on Windows
        (reports / "20261201T030000Z.html").symlink_to(outside)
    assert rotate(reports, 1) == ["20261201T030000Z"]
    left = sorted(p.name for p in reports.iterdir() if p.name != "20261201T030000Z.html")
    assert left == ["20261201T030000Z.bak", "20261202T030000Z.json", "keep-me.txt", "notes.json"]
    assert outside.read_text(encoding="utf-8") == "keep"


def _directory_link(link: Path, target: Path) -> None:
    """A junction on Windows (no privilege needed), a symbolic link elsewhere."""
    if sys.platform == "win32":
        made = subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(link), str(target)], capture_output=True, check=False
        )
        assert made.returncode == 0, made.stdout + made.stderr
    else:
        link.symlink_to(target, target_is_directory=True)


def test_a_linked_reports_folder_is_refused(tmp_path: Path) -> None:
    state = tmp_path / "state"
    state.mkdir()
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (elsewhere / "20200101T000000Z.json").write_text("precious", encoding="utf-8")
    _directory_link(state / "reports", elsewhere)
    with pytest.raises(OSError, match="link or junction"):
        record_run(state, make_report("2026-12-01T03:00:00+00:00"), snapshot(), SARIF, "x")
    assert [p.name for p in elsewhere.iterdir()] == ["20200101T000000Z.json"]


def test_os_log_commands_and_failures() -> None:
    runner = FakeRunner({("logger",): ok(""), ("eventcreate",): ok("SUCCESS")})
    assert log_to_os(summary(), "linux", runner) is None
    assert runner.calls[-1][:5] == ("logger", "-t", "deb-sec-audit", "-p", "user.notice")
    assert log_to_os(summary(drift=True), "darwin", runner) is None
    assert runner.calls[-1][4] == "user.warning"
    assert log_to_os(summary(exploited=1), "windows", runner) is None
    win = runner.calls[-1]
    assert win[:7] == ("eventcreate", "/L", "APPLICATION", "/SO", "deb-sec-audit", "/T", "WARNING")
    assert win[8] == "101"
    denied = FakeRunner({("eventcreate",): CommandResult(1, "", "ERROR: Access is denied.")})
    assert "needs Administrator" in (log_to_os(summary(), "windows", denied) or "")
    assert "not available" in (log_to_os(summary(), "linux", FakeRunner({})) or "")


# --------------------------------------------------------------------------------------
# Schedule installers
# --------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "expected"), [("03:00", (3, 0)), ("7:05", (7, 5)), ("23:59", (23, 59))]
)
def test_parse_time(text: str, expected: tuple[int, int]) -> None:
    assert parse_time(text) == expected


@pytest.mark.parametrize("text", ["24:00", "3pm", "03:60", ""])
def test_parse_time_rejects(text: str) -> None:
    with pytest.raises(ScheduleError):
        parse_time(text)


def test_linux_installer_has_service_timer_and_quoting() -> None:
    name, script = generate("linux", ARGV, "02:30", STATE)
    assert name == "install-schedule.sh"
    assert f"/etc/systemd/system/{UNIT}.timer" in script
    assert "OnCalendar=*-*-* 02:30:00" in script and "Persistent=true" in script
    assert (
        'ExecStart="/opt/venv/bin/python" "-m" "deb_sec_audit" "monitor" "--state-dir" '
        '"/var/lib/deb sec audit" "--policy" "/etc/dsa/org.toml"'
    ) in script
    assert "STATE_DIR='/var/lib/deb sec audit'" in script
    assert "DRY-RUN mode" in script and "systemctl enable --now" in script
    assert "$(cat <<" not in script  # bash 3.2 safe


def test_macos_installer_is_a_launchd_plist() -> None:
    _, script = generate("darwin", ARGV, "04:15", "/Library/Application Support/deb-sec-audit")
    assert f"/Library/LaunchDaemons/{LAUNCHD_LABEL}.plist" in script
    assert "<integer>4</integer>" in script and "<integer>15</integer>" in script
    assert "<string>/opt/venv/bin/python</string>" in script
    assert "launchctl bootstrap system" in script


def test_windows_installer_and_argument_quoting() -> None:
    argv = monitor_command(
        [r"C:\Program Files\Python\python.exe", "-m", "deb_sec_audit"],
        r"C:\ProgramData\deb-sec-audit\monitor",
        r"C:\Policies\org's.toml",
    )
    name, script = generate("windows", argv, "03:00", r"C:\ProgramData\deb-sec-audit\monitor")
    assert name == "install-schedule.ps1"
    assert r"$Execute = 'C:\Program Files\Python\python.exe'" in script
    assert "--policy C:\\Policies\\org''s.toml" in script  # PowerShell doubles the quote
    assert "-UserId 'SYSTEM'" in script and "New-ScheduledTaskTrigger -Daily -At $At" in script
    assert "function Protect-Folder" in script and "Protect-Folder $StateDir" in script
    assert "Protect-Folder (Join-Path $StateDir 'reports')" in script
    assert "WARNING: could not restrict" not in script  # a folder left open is an error
    remediate = generate_powershell_script([])
    assert "Protect-Folder ($ProgramData + '\\deb-sec-audit\\backups')" in remediate
    assert "Protect-Folder $BackupDir" in remediate
    assert _windows_arguments(["a b", 'q"x', "end\\"]) == '"a b" "q\\"x" end\\'
    assert _windows_arguments(["tail\\ space\\"]) == '"tail\\ space\\\\"'
    with pytest.raises(ScheduleError):
        generate("freebsd", argv, "03:00", "/x")


def _bash() -> str | None:
    if sys.platform == "win32":
        git_bash = Path(r"C:\Program Files\Git\bin\bash.exe")
        return str(git_bash) if git_bash.exists() else None
    return "/bin/bash" if Path("/bin/bash").exists() else shutil.which("bash")


@pytest.mark.skipif(_bash() is None, reason="bash not available")
@pytest.mark.parametrize("system", ["linux", "darwin"])
def test_bash_installers_parse_and_dry_run(system: str, tmp_path: Path) -> None:
    _, script = generate(system, ARGV, "03:00", STATE)
    path = tmp_path / "install.sh"
    path.write_text(script, encoding="utf-8", newline="\n")
    bash = _bash()
    assert bash is not None
    assert subprocess.run([bash, "-n", str(path)], capture_output=True, check=False).returncode == 0
    dry = subprocess.run([bash, str(path)], capture_output=True, text=True, timeout=60, check=False)
    assert dry.returncode == 0, dry.stderr
    assert "DRY-RUN mode" in dry.stdout and "would write" in dry.stdout
    assert ('"/var/lib/deb sec audit"' in dry.stdout) or ("<string>/var/lib" in dry.stdout)
    wrong = subprocess.run([bash, str(path), "--bogus"], capture_output=True, check=False)
    assert wrong.returncode == 2


_POWERSHELL = shutil.which("powershell") or shutil.which("pwsh")


@pytest.mark.skipif(_POWERSHELL is None, reason="PowerShell not installed")
def test_windows_installer_parses_and_dry_runs(tmp_path: Path) -> None:
    argv = monitor_command(
        [r"C:\Program Files\Python\python.exe", "-m", "deb_sec_audit"],
        r"C:\ProgramData\deb-sec-audit\monitor",
    )
    _, script = generate("windows", argv, "03:00", r"C:\ProgramData\deb-sec-audit\monitor")
    path = tmp_path / "install-schedule.ps1"
    path.write_text(script, encoding="utf-8-sig", newline="\r\n")
    assert _POWERSHELL is not None
    parse = (
        "$e = $null; $t = $null; [void][System.Management.Automation.Language.Parser]::ParseFile("
        f"'{path}', [ref]$t, [ref]$e); $e | ForEach-Object {{ $_.Message }}; exit $e.Count"
    )
    checked = subprocess.run(
        [_POWERSHELL, "-NoProfile", "-NonInteractive", "-Command", parse],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert checked.returncode == 0, checked.stdout + checked.stderr
    dry = subprocess.run(
        [
            _POWERSHELL,
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            str(path),
        ],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert dry.returncode == 0, dry.stdout + dry.stderr
    assert "DRY-RUN mode" in dry.stdout and "daily at 03:00 as SYSTEM" in dry.stdout


def _protect(path: Path, tmp_path: Path) -> subprocess.CompletedProcess[str]:
    script = tmp_path / "protect.ps1"
    script.write_text(
        "param([string]$Path)\n"
        "Set-StrictMode -Version 2.0\n"
        "$ErrorActionPreference = 'Stop'\n"
        "function Write-Log([string]$Message) { Write-Host $Message }\n"
        f"{PROTECT_FOLDER}\n"
        "Protect-Folder $Path\n"
        "Write-Host 'protected'\n",
        encoding="utf-8-sig",
    )
    assert _POWERSHELL is not None
    options = ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass"]
    return subprocess.run(
        [_POWERSHELL, *options, "-File", str(script), str(path)],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )


def _access_sids(path: Path) -> str:
    assert _POWERSHELL is not None
    command = (
        f"$acl = Get-Acl -LiteralPath '{path}'; "
        "$sids = $acl.Access | ForEach-Object { "
        "$_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value }; "
        "($acl.AreAccessRulesProtected, (($sids | Sort-Object -Unique) -join ',')) -join ' '"
    )
    done = subprocess.run(
        [_POWERSHELL, "-NoProfile", "-NonInteractive", "-Command", command],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    return done.stdout.strip()


@pytest.mark.skipif(sys.platform != "win32" or _POWERSHELL is None, reason="Windows only")
def test_private_folders_are_locked_and_links_refused(tmp_path: Path) -> None:
    folder = tmp_path / "new" / "state"
    done = _protect(folder, tmp_path)
    try:
        assert done.returncode == 0 and "protected" in done.stdout, done.stdout + done.stderr
        assert _access_sids(folder) == "True S-1-5-18,S-1-5-32-544"
    finally:  # let this (possibly not elevated) user delete the test folder again
        subprocess.run(
            ["icacls", str(folder), "/reset"], capture_output=True, check=False, timeout=60
        )

    # Entries already on the folder itself (OWNER RIGHTS, Users) are removed too.
    crowded = tmp_path / "crowded"
    crowded.mkdir()
    subprocess.run(
        ["icacls", str(crowded), "/grant", "*S-1-3-4:(OI)(CI)F", "*S-1-5-32-545:(OI)(CI)R"],
        capture_output=True,
        check=True,
        timeout=60,
    )
    try:
        assert _protect(crowded, tmp_path).returncode == 0
        assert _access_sids(crowded) == "True S-1-5-18,S-1-5-32-544"
    finally:
        subprocess.run(
            ["icacls", str(crowded), "/reset"], capture_output=True, check=False, timeout=60
        )

    target = tmp_path / "target"
    target.mkdir()
    before = _access_sids(target)
    _directory_link(tmp_path / "junction", target)
    refused = _protect(tmp_path / "junction", tmp_path)
    assert refused.returncode == 1 and "link or junction" in refused.stdout
    assert _access_sids(target) == before  # nothing was changed through the link

    (tmp_path / "file").write_text("x", encoding="utf-8")
    not_a_folder = _protect(tmp_path / "file", tmp_path)
    assert not_a_folder.returncode == 1 and "not a folder" in not_a_folder.stdout


# --------------------------------------------------------------------------------------
# CLI: init-policy, scan --policy --html-out, monitor, schedule
# --------------------------------------------------------------------------------------


def windows_cli(monkeypatch: pytest.MonkeyPatch, report_factory: Any = None) -> None:
    fake = test_os_cve.FakeAdvisories()
    monkeypatch.setattr(cli_module, "current_system", lambda: "windows")
    monkeypatch.setattr(
        cli_module,
        "run_windows_audit",
        report_factory or (lambda **kw: test_windows.failing_report()),
    )
    monkeypatch.setattr(
        cli_module,
        "scan_windows",
        lambda target, cache, offline=False: scan_windows(
            target, cache, client=fake.client(), offline=offline
        ),
    )
    monkeypatch.setattr(cli_module, "_today", lambda: date(2026, 12, 1))


def test_init_policy_writes_the_template_once(tmp_path: Path) -> None:
    runner = CliRunner()
    path = tmp_path / "org.toml"
    assert runner.invoke(app, ["init-policy", str(path)]).exit_code == 0
    assert "[limits]" in path.read_text(encoding="utf-8")
    again = runner.invoke(app, ["init-policy", str(path)])
    assert again.exit_code == 3 and "already exists" in " ".join(again.output.split())
    assert runner.invoke(app, ["init-policy", str(path), "--force"]).exit_code == 0


def test_scan_with_policy_and_html(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    windows_cli(monkeypatch)
    policy = tmp_path / "org.toml"
    policy.write_text(
        "[limits]\npassword_min_length = 12\n\n"
        '[[waivers]]\nid = "CVE-2026-0302"\nreason = "exploited client bug; SMB client '
        'disabled by GPO"\nexpires = 2027-01-15\n',
        encoding="utf-8",
    )
    html = tmp_path / "out" / "report.html"
    result = CliRunner().invoke(
        app, ["scan", "--json", "--policy", str(policy), "--html-out", str(html)]
    )
    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert payload["policy"]["limits"]["password_min_length"] == 12
    assert [w["id"] for w in payload["policy"]["waived_advisories"]] == ["CVE-2026-0302"]
    assert "CVE-2026-0302" not in payload["cve"]["exploited_cves"]
    assert payload["generated_at"].endswith("+00:00")
    page = html.read_text(encoding="utf-8")
    assert "Security audit report:" in page and "CVE-2026-0302" in page  # listed as waived
    assert any("HTML report written" in n for n in payload["notes"])


def test_scan_rejects_an_invalid_policy(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    windows_cli(monkeypatch)
    bad = tmp_path / "bad.toml"
    bad.write_text("[limits]\npasword_min_length = 12\n", encoding="utf-8")
    result = CliRunner().invoke(app, ["scan", "--policy", str(bad)])
    assert result.exit_code == 3
    assert "pasword_min_length" in result.output


def test_policy_from_environment(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    windows_cli(monkeypatch)
    policy = tmp_path / "env.toml"
    policy.write_text('[controls]\ndisabled = ["win.rdp.nla"]\n', encoding="utf-8")
    result = CliRunner().invoke(app, ["scan", "--json"], env={"DEB_SEC_AUDIT_POLICY": str(policy)})
    payload = json.loads(result.output)
    assert payload["policy"]["disabled_controls"] == ["win.rdp.nla"]


def test_monitor_command_records_runs(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    logged: list[RunSummary] = []
    windows_cli(monkeypatch)
    monkeypatch.setattr(cli_module, "log_to_os", lambda s, system: logged.append(s) or None)
    state = tmp_path / "state"
    runner = CliRunner()
    first = runner.invoke(app, ["monitor", "--state-dir", str(state)])
    assert first.exit_code == 0, first.output
    assert "baseline created" in first.output
    second = runner.invoke(app, ["monitor", "--state-dir", str(state), "--fail-on-critical"])
    assert second.exit_code == 2  # the fake advisories include an exploited CVE
    assert "no drift" in second.output
    assert [s.baseline_created for s in logged] == [True, False]
    assert (state / "latest.html").is_file() and (state / "baseline.json").is_file()

    def drifted(**kw: Any) -> HardeningReport:
        changed = test_windows.failing_report()
        changed.checks = changed.checks[1:]  # a control disappeared
        return changed

    windows_cli(monkeypatch, drifted)
    third = runner.invoke(app, ["monitor", "--state-dir", str(state), "--fail-on-drift"])
    assert third.exit_code == 1 and "DRIFT" in third.output
    off = runner.invoke(app, ["monitor", "--state-dir", str(state), "--no-os-log"])
    assert off.exit_code == 0 and len(logged) == 3


def test_schedule_command_writes_an_installer(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(cli_module, "current_system", lambda: "linux")
    out = tmp_path / "install.sh"
    policy = tmp_path / "org.toml"
    policy.write_text("", encoding="utf-8")
    result = CliRunner().invoke(
        app,
        ["schedule", "--time", "05:45", "--policy", str(policy), "--out", str(out)],
    )
    assert result.exit_code == 0, result.output
    script = out.read_text(encoding="utf-8")
    assert "OnCalendar=*-*-* 05:45:00" in script
    assert f'"{sys.executable}" "-m" "deb_sec_audit" "monitor"'.replace("\\", "\\\\") in script
    assert str(policy.resolve()).replace("\\", "\\\\") in script

    win = tmp_path / "install.ps1"
    other = CliRunner().invoke(app, ["schedule", "--for", "windows", "--out", str(win)])
    assert other.exit_code == 0
    assert win.read_bytes().startswith(b"\xef\xbb\xbf#Requires")
    assert "$Execute = 'deb-sec-audit'" in win.read_text(encoding="utf-8-sig")
    assert CliRunner().invoke(app, ["schedule", "--time", "25:00"]).exit_code == 3
    assert CliRunner().invoke(app, ["schedule", "--for", "beos"]).exit_code == 3


def test_schedule_passes_offline_and_skip_cve_to_the_job(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(cli_module, "current_system", lambda: "linux")
    out = tmp_path / "install.sh"
    result = CliRunner().invoke(app, ["schedule", "--offline", "--skip-cve", "--out", str(out)])
    assert result.exit_code == 0, result.output
    assert '"--offline" "--skip-cve"' in out.read_text(encoding="utf-8")
    lines = result.output.splitlines()
    assert f"  review:  bash {shlex.quote(out.as_posix())}" in lines  # the dry-run needs no root
    assert f"  install: sudo bash {shlex.quote(out.as_posix())} --apply" in lines


@pytest.mark.parametrize("system", ["linux", "darwin", "windows"])
def test_schedule_prints_commands_that_can_be_pasted(
    system: str, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(cli_module, "current_system", lambda: system)
    out = tmp_path / "Sec Reports (x86)" / ("inst.ps1" if system == "windows" else "inst.sh")
    # A narrow terminal must not break the commands over two lines.
    result = CliRunner().invoke(app, ["schedule", "--out", str(out)], env={"COLUMNS": "40"})
    assert result.exit_code == 0, result.output
    assert out.is_file()
    lines = result.output.splitlines()
    if system == "windows":
        review = f'powershell -NoProfile -ExecutionPolicy Bypass -File "{out}"'
        assert f"  review:  {review}" in lines
        assert f"  install: {review} -Apply" in lines
    else:
        assert f"  review:  bash {shlex.quote(out.as_posix())}" in lines
        assert f"  install: sudo bash {shlex.quote(out.as_posix())} --apply" in lines


def test_printed_commands_are_quoted_for_the_shell() -> None:
    command = cli_module._command_line
    plain = r"C:\Tools\install-schedule.ps1"
    assert command("windows", "powershell", "-File", plain) == f"powershell -File {plain}"
    spaced = r"C:\Sec Reports (x86)\a&b\inst.ps1"  # spaces, brackets and & need quotes
    assert command("windows", "-File", spaced) == f'-File "{spaced}"'
    # Inside "..." PowerShell expands $ and reads ` and curly double quotes, so each of
    # them gets a backtick; the double quotes keep & as text in cmd.
    assert command("windows", r"C:\Users\me\$new\i.ps1") == r'"C:\Users\me\`$new\i.ps1"'
    assert command("windows", r"C:\a`b\i.ps1") == r'"C:\a``b\i.ps1"'
    assert command("windows", r"C:\Tom & Jerry $5\i.ps1") == r'"C:\Tom & Jerry `$5\i.ps1"'
    tricky = "C:\\Bob's \u201cnew\u201d \u2019x\u2019\\i.ps1"
    expected = '"C:\\Bob\'s `\u201cnew`\u201d \u2019x\u2019\\i.ps1"'
    assert command("windows", tricky) == expected
    assert command("windows", "C:\\Bob's files\\i.ps1") == '"C:\\Bob\'s files\\i.ps1"'
    assert command("linux", "bash", "/srv/my dir/install.sh") == "bash '/srv/my dir/install.sh'"
    assert command("linux", "bash", "/srv/$new/x.sh") == "bash '/srv/$new/x.sh'"
    assert command("darwin", "bash", "install-schedule.sh") == "bash install-schedule.sh"


def test_windows_commands_keep_a_dollar_sign_in_a_path(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(cli_module, "current_system", lambda: "windows")
    out = tmp_path / "$new" / "inst.ps1"
    result = CliRunner().invoke(app, ["schedule", "--out", str(out)], env={"COLUMNS": "40"})
    assert result.exit_code == 0, result.output
    shown = str(out).replace("$", "`$")  # PowerShell's escape inside double quotes
    review = f'powershell -NoProfile -ExecutionPolicy Bypass -File "{shown}"'
    assert f"  review:  {review}" in result.output.splitlines()
    assert f"  install: {review} -Apply" in result.output.splitlines()


@pytest.mark.parametrize("lead", ["-", "+"])
@pytest.mark.parametrize("system", ["linux", "windows"])
def test_printed_paths_do_not_start_with_an_option_sign(
    system: str, lead: str, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(cli_module, "current_system", lambda: system)
    monkeypatch.chdir(tmp_path)
    runner = CliRunner()
    name = f"{lead}x.ps1" if system == "windows" else f"{lead}x.sh"
    result = runner.invoke(app, ["schedule", f"--out={name}"])
    assert result.exit_code == 0, result.output
    assert (tmp_path / name).is_file()
    if system == "windows":  # the full path: -Apply runs in an elevated PowerShell
        shown = cli_module._command_line(system, os.path.abspath(name))
        review = f"powershell -NoProfile -ExecutionPolicy Bypass -File {shown}"
    else:  # bash reads "-x.sh" and "+x.sh" as options
        review = f"bash ./{name}"
    assert f"  review:  {review}" in result.output.splitlines()
    policy = runner.invoke(app, ["init-policy", "--", f"{lead}p.toml"])
    assert policy.exit_code == 0, policy.output
    assert (tmp_path / f"{lead}p.toml").is_file()
    prefix = ".\\" if system == "windows" else "./"
    shown = cli_module._command_line(system, f"{prefix}{lead}p.toml")
    assert f"  deb-sec-audit scan --policy {shown}" in policy.output.splitlines()


def test_commands_for_another_computer_use_its_path_syntax(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.chdir(tmp_path)
    runner = CliRunner()
    monkeypatch.setattr(cli_module, "current_system", lambda: "windows")
    result = runner.invoke(app, ["schedule", "--for", "linux", "--out=-x.sh"])
    assert result.exit_code == 0, result.output
    assert "  review:  bash ./-x.sh" in result.output.splitlines()
    monkeypatch.setattr(cli_module, "current_system", lambda: "linux")
    result = runner.invoke(app, ["schedule", "--for", "windows", "--out=-x.ps1"])
    assert result.exit_code == 0, result.output
    review = "powershell -NoProfile -ExecutionPolicy Bypass -File .\\-x.ps1"
    assert f"  review:  {review}" in result.output.splitlines()


def test_windows_installer_path_must_not_have_brackets(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    # powershell -File reads [ ] as wildcards: "Project [2024]" can run "Project 2".
    monkeypatch.setattr(cli_module, "current_system", lambda: "windows")
    runner = CliRunner()
    out = tmp_path / "Project [2024]" / "install-schedule.ps1"
    result = runner.invoke(app, ["schedule", "--out", str(out)])
    assert result.exit_code == 3, result.output
    assert "wildcards" in " ".join(result.output.split())
    assert not out.parent.exists()
    folder = tmp_path / "Audit [2026]"  # the current folder is part of the path too
    folder.mkdir()
    monkeypatch.chdir(folder)
    assert runner.invoke(app, ["schedule"]).exit_code == 3
    assert not (folder / "install-schedule.ps1").exists()
    # An installer written for another computer is not run from this path.
    monkeypatch.setattr(cli_module, "current_system", lambda: "linux")
    assert runner.invoke(app, ["schedule", "--for", "windows"]).exit_code == 0
    # ... but the path it shows for that computer must not have them either.
    shown = Path("Project [2024]") / "install-schedule.ps1"
    result = runner.invoke(app, ["schedule", "--for", "windows", "--out", str(shown)])
    assert result.exit_code == 3, result.output
    assert not (folder / "Project [2024]").exists()


def test_windows_installer_path_must_not_have_a_cmd_variable(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    # cmd expands %NAME% even inside double quotes, so the pasted command could name
    # another script; a single % is kept as it is.
    monkeypatch.setattr(cli_module, "current_system", lambda: "windows")
    runner = CliRunner()
    out = tmp_path / "Backup %DATE%" / "install-schedule.ps1"
    result = runner.invoke(app, ["schedule", "--out", str(out)])
    assert result.exit_code == 3, result.output
    assert "variable" in " ".join(result.output.split())
    assert not out.parent.exists()
    fine = tmp_path / "50% off" / "install-schedule.ps1"
    result = runner.invoke(app, ["schedule", "--out", str(fine)], env={"COLUMNS": "40"})
    assert result.exit_code == 0, result.output
    assert f'-File "{fine}" -Apply' in result.output


@pytest.mark.skipif(sys.platform == "win32", reason='Windows file names cannot contain "')
def test_windows_installer_path_from_another_system_must_not_have_a_double_quote(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(cli_module, "current_system", lambda: "linux")
    monkeypatch.chdir(tmp_path)
    result = CliRunner().invoke(app, ["schedule", "--for", "windows", "--out", 'a"b c.ps1'])
    assert result.exit_code == 3, result.output
    assert not (tmp_path / 'a"b c.ps1').exists()


@pytest.mark.skipif(sys.platform == "win32", reason="Windows cannot delete the current folder")
def test_schedule_for_windows_in_a_deleted_folder_fails_cleanly(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(cli_module, "current_system", lambda: "linux")
    gone = tmp_path / "gone"
    gone.mkdir()
    monkeypatch.chdir(gone)
    gone.rmdir()
    result = CliRunner().invoke(app, ["schedule", "--for", "windows"])
    assert result.exit_code == 3, result.output
    assert result.exception is None or isinstance(result.exception, SystemExit)


@pytest.mark.skipif(sys.platform == "win32", reason="Windows file names cannot end in \\")
def test_printed_windows_command_keeps_a_final_backslash_once(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(cli_module, "current_system", lambda: "linux")
    monkeypatch.chdir(tmp_path)
    result = CliRunner().invoke(app, ["schedule", "--for", "windows", "--out", "inst\\"])
    assert result.exit_code == 0, result.output
    review = "powershell -NoProfile -ExecutionPolicy Bypass -File inst\\"
    assert f"  review:  {review}" in result.output.splitlines()
    assert f"  install: {review} -Apply" in result.output.splitlines()


def test_schedule_says_when_the_installer_name_is_a_folder(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(cli_module, "current_system", lambda: "linux")
    monkeypatch.chdir(tmp_path)
    (tmp_path / "install-schedule.sh").mkdir()  # the default name
    for args in (["schedule"], ["schedule", "--force"]):
        result = CliRunner().invoke(app, args)
        assert result.exit_code == 3, result.output
        assert "is a folder, not a file" in " ".join(result.output.split())


@pytest.mark.skipif(sys.platform == "win32", reason="Windows file names cannot end in \\")
def test_messages_show_a_final_backslash_once(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(cli_module, "current_system", lambda: "linux")
    monkeypatch.chdir(tmp_path)
    runner = CliRunner()
    first = runner.invoke(app, ["schedule", "--out", "inst\\"])
    assert first.exit_code == 0, first.output
    assert "Schedule installer written to inst\\. It is dry-run by default:" in first.output
    again = runner.invoke(app, ["schedule", "--out", "inst\\"])
    assert again.exit_code == 3
    assert "inst\\ already exists" in again.output and "inst\\\\" not in again.output


@pytest.mark.skipif(sys.platform == "win32", reason="Windows file names cannot contain ':'")
def test_printed_paths_keep_text_that_looks_like_an_emoji_code(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(cli_module, "current_system", lambda: "linux")
    path = tmp_path / ":fire:" / "org.toml"
    result = CliRunner().invoke(app, ["init-policy", str(path)])
    assert result.exit_code == 0, result.output
    assert (
        f"  deb-sec-audit scan --policy {shlex.quote(path.as_posix())}"
        in result.output.splitlines()
    )


def test_schedule_does_not_replace_an_existing_file(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(cli_module, "current_system", lambda: "windows")
    monkeypatch.chdir(tmp_path)
    runner = CliRunner()
    assert runner.invoke(app, ["schedule"]).exit_code == 0
    installer = tmp_path / "install-schedule.ps1"  # the default name
    installer.write_text("# reviewed and edited\n", encoding="utf-8")
    again = runner.invoke(app, ["schedule", "--time", "04:00"])
    assert again.exit_code == 3, again.output
    assert "already exists" in " ".join(again.output.split()) and "--force" in again.output
    assert installer.read_text(encoding="utf-8") == "# reviewed and edited\n"
    replaced = runner.invoke(app, ["schedule", "--time", "04:00", "--force"])
    assert replaced.exit_code == 0, replaced.output
    assert "$At = '04:00'" in installer.read_text(encoding="utf-8-sig")


@pytest.mark.skipif(sys.platform == "win32", reason="symbolic links need extra rights")
def test_schedule_treats_a_dangling_link_as_an_existing_file(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(cli_module, "current_system", lambda: "linux")
    link = tmp_path / "install.sh"
    link.symlink_to(tmp_path / "elsewhere" / "target.sh")
    result = CliRunner().invoke(app, ["schedule", "--out", str(link)])
    assert result.exit_code == 3 and "already exists" in " ".join(result.output.split())
    assert not (tmp_path / "elsewhere").exists()


def test_unwritable_paths_exit_3_without_a_traceback(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(cli_module, "current_system", lambda: "linux")
    blocker = tmp_path / "blocker"
    blocker.write_text("a file where a folder is needed", encoding="utf-8")
    runner = CliRunner()
    for args in (
        ["schedule", "--out", str(blocker / "install.sh")],
        ["init-policy", str(blocker / "org.toml")],
    ):
        result = runner.invoke(app, args)
        assert result.exit_code == 3, result.output
        assert "Cannot write" in " ".join(result.output.split())
        assert result.exception is None or isinstance(result.exception, SystemExit)


def test_init_policy_prints_a_command_that_can_be_pasted(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(cli_module, "current_system", lambda: "linux")
    path = tmp_path / "my policy.toml"
    result = CliRunner().invoke(app, ["init-policy", str(path)], env={"COLUMNS": "40"})
    assert result.exit_code == 0, result.output
    expected = f"  deb-sec-audit scan --policy {shlex.quote(path.as_posix())}"
    assert expected in result.output.splitlines()


@pytest.mark.parametrize("system", ["linux", "darwin"])
def test_bash_installer_install_steps_are_not_indented(system: str) -> None:
    _, script = generate(system, ARGV, "03:00", STATE)
    install = script.split('chmod 0750 "$STATE_DIR"\n', 1)[1]
    assert install.strip()
    assert [line for line in install.splitlines() if line.startswith(" ")] == []


def test_monitor_state_directory_is_private(tmp_path: Path) -> None:
    state = tmp_path / "new-state"
    record_run(state, make_report("2026-12-01T03:00:00+00:00"), snapshot(), SARIF, "x")
    if sys.platform != "win32":
        assert state.stat().st_mode & 0o007 == 0  # nothing for "other" users
    assert (state / "baseline.json").is_file()


# --------------------------------------------------------------------------------------
# 1.0.3: paths that the printed commands and the scheduled job can use
# --------------------------------------------------------------------------------------


def test_only_a_variable_name_between_percent_signs_counts_as_a_cmd_variable() -> None:
    variable = cli_module._CMD_VARIABLE
    for text in (
        r"C:\Backup %DATE%\i.ps1",
        r"%ProgramFiles(x86)%\dsa",
        r"C:\%PATH:~0,5%\i.ps1",
        r"C:\%PATH:a b=c%\i.ps1",
    ):
        assert variable.search(text), text
    for text in (
        r"C:\Docs\10% - 20% plans\i.ps1",
        r"C:\Sale 50% off, 20% more\i.ps1",
        r"C:\50%,20%\i.ps1",
        r"C:\50% off\i.ps1",
    ):
        assert not variable.search(text), text


@pytest.mark.parametrize("folder", ["10% - 20% plans", "Sale 50% off, 20% more"])
def test_windows_installer_path_may_have_two_separate_percent_signs(
    folder: str, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(cli_module, "current_system", lambda: "windows")
    out = tmp_path / folder / "install-schedule.ps1"
    result = CliRunner().invoke(app, ["schedule", "--out", str(out)], env={"COLUMNS": "40"})
    assert result.exit_code == 0, result.output
    assert out.is_file()
    assert f'-File "{out}" -Apply' in result.output


def test_powershell_literals_keep_curly_single_quotes_as_text() -> None:
    # PowerShell also ends a single-quoted string at U+2018 to U+201B; doubled, each
    # one is read as that one character.
    assert quote("Bob's") == "'Bob''s'"
    assert quote("Bob\u2019s \u2018x\u2019 \u201a\u201b") == (
        "'Bob\u2019\u2019s \u2018\u2018x\u2019\u2019 \u201a\u201a\u201b\u201b'"
    )
    argv = monitor_command(
        ["C:\\Users\\Bob\u2019s\\python.exe", "-m", "deb_sec_audit"], "C:\\Bob\u2019s reports"
    )
    _, script = generate("windows", argv, "03:00", "C:\\Bob\u2019s reports")
    assert "$StateDir = 'C:\\Bob\u2019\u2019s reports'" in script
    assert "$Execute = 'C:\\Users\\Bob\u2019\u2019s\\python.exe'" in script


@pytest.mark.skipif(_POWERSHELL is None, reason="PowerShell not installed")
def test_windows_installer_with_curly_quotes_parses_and_dry_runs(tmp_path: Path) -> None:
    state = "C:\\Bob\u2019s \u2018audit\u2019 reports; Write-Host INJECTED"
    argv = monitor_command(["C:\\Python\u2019s\\python.exe", "-m", "deb_sec_audit"], state)
    _, script = generate("windows", argv, "03:00", state)
    path = tmp_path / "install-schedule.ps1"
    path.write_text(script, encoding="utf-8-sig", newline="\r\n")
    assert _POWERSHELL is not None
    parse = (
        "$e = $null; $t = $null; [void][System.Management.Automation.Language.Parser]::ParseFile("
        f"'{path}', [ref]$t, [ref]$e); $e | ForEach-Object {{ $_.Message }}; exit $e.Count"
    )
    checked = subprocess.run(
        [_POWERSHELL, "-NoProfile", "-NonInteractive", "-Command", parse],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert checked.returncode == 0, checked.stdout + checked.stderr
    dry = subprocess.run(
        [
            _POWERSHELL,
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            str(path),
        ],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert dry.returncode == 0, dry.stdout + dry.stderr
    assert "DRY-RUN mode" in dry.stdout
    # The text after the quote stays inside the string: it is shown, never run.
    assert "INJECTED" in dry.stdout and "\nINJECTED" not in dry.stdout


@pytest.mark.parametrize("system", ["linux", "windows"])
def test_a_relative_state_dir_becomes_a_full_path_for_the_job(
    system: str, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    # The job starts in / or System32, but the installer protects the folder it names.
    monkeypatch.setattr(cli_module, "current_system", lambda: system)
    monkeypatch.chdir(tmp_path)
    name = "inst.ps1" if system == "windows" else "inst.sh"
    result = CliRunner().invoke(app, ["schedule", "--state-dir", "reports", "--out", name])
    assert result.exit_code == 0, result.output
    script = (tmp_path / name).read_text(encoding="utf-8-sig")
    full = os.path.abspath("reports")
    if system == "windows":
        assert f"$StateDir = {quote(full)}" in script
        assert "--state-dir reports" not in script
    else:
        assert f"STATE_DIR={shlex.quote(full)}" in script
        assert '"--state-dir" "reports"' not in script


@pytest.mark.parametrize(
    ("target", "here_is", "option", "value"),
    [
        ("linux", "windows", "--state-dir", "reports"),
        ("macos", "windows", "--state-dir", "reports/daily"),
        ("windows", "linux", "--state-dir", "reports"),
        ("windows", "linux", "--state-dir", "\\reports"),
        ("windows", "linux", "--policy", "org.toml"),
        ("linux", "windows", "--policy", "org.toml"),
    ],
)
def test_a_job_for_another_computer_needs_full_paths(
    target: str,
    here_is: str,
    option: str,
    value: str,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.setattr(cli_module, "current_system", lambda: here_is)
    monkeypatch.chdir(tmp_path)
    runner = CliRunner()
    assert runner.invoke(app, ["init-policy", "org.toml"]).exit_code == 0
    result = runner.invoke(app, ["schedule", "--for", target, option, value, "--out", "inst"])
    assert result.exit_code == 3, result.output
    assert "needs a full path" in " ".join(result.output.split())
    assert not (tmp_path / "inst").exists()


@pytest.mark.parametrize(
    ("target", "state"),
    [
        ("windows", r"C:\ProgramData\dsa"),
        ("windows", r"D:/audit/dsa"),
        ("windows", r"\\server\share\dsa"),
        ("linux", "/srv/dsa"),
        ("macos", "/Library/dsa"),
    ],
)
def test_full_paths_for_another_computer_are_kept(
    target: str, state: str, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    here_is = "linux" if target == "windows" else "windows"
    monkeypatch.setattr(cli_module, "current_system", lambda: here_is)
    monkeypatch.chdir(tmp_path)
    result = CliRunner().invoke(
        app, ["schedule", "--for", target, "--state-dir", state, "--out", "inst"]
    )
    assert result.exit_code == 0, result.output
    script = (tmp_path / "inst").read_text(encoding="utf-8-sig")
    assert (quote(state) if target == "windows" else shlex.quote(state)) in script


@pytest.mark.parametrize(
    ("target", "policy"),
    [
        ("linux", "/etc/dsa/org.toml"),
        ("macos", "/Library/dsa/org.toml"),
        ("windows", r"C:\dsa\org.toml"),
    ],
)
def test_a_full_policy_path_for_another_computer_is_kept(
    target: str, policy: str, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    # Made on Windows for Linux, the path must keep its / (not become \etc\dsa\...).
    # The file is on the other computer, so this one does not try to read it.
    here_is = "linux" if target == "windows" else "windows"
    monkeypatch.setattr(cli_module, "current_system", lambda: here_is)
    monkeypatch.chdir(tmp_path)
    result = CliRunner().invoke(
        app, ["schedule", "--for", target, "--policy", policy, "--out", "inst"]
    )
    assert result.exit_code == 0, result.output
    assert "checks the policy file when it runs" in result.output
    script = (tmp_path / "inst").read_text(encoding="utf-8-sig")
    assert policy in script
    assert "\\etc\\" not in script and "\\Library\\" not in script


def test_a_broken_policy_on_this_computer_is_not_scheduled(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.chdir(tmp_path)
    (tmp_path / "bad.toml").write_text("[limits\n", encoding="utf-8")
    result = CliRunner().invoke(app, ["schedule", "--policy", "bad.toml", "--out", "inst"])
    assert result.exit_code == 3, result.output
    assert "Invalid policy" in result.output
    assert not (tmp_path / "inst").exists()


@pytest.mark.parametrize("here", [True, False])
def test_task_scheduler_variables_are_refused_in_the_job(
    here: bool, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    # Task Scheduler expands %NAME% in the task's program and arguments, but the
    # installer protects the folder as written: they would be different folders.
    monkeypatch.setattr(cli_module, "current_system", lambda: "windows" if here else "linux")
    monkeypatch.chdir(tmp_path)
    runner = CliRunner()
    args = ["schedule", "--out", "inst.ps1", "--state-dir", r"C:\Backup %DATE%\dsa"]
    if not here:
        args += ["--for", "windows"]
    result = runner.invoke(app, args)
    assert result.exit_code == 3, result.output
    assert "Task Scheduler reads %NAME%" in " ".join(result.output.split())
    assert not (tmp_path / "inst.ps1").exists()
    # systemd gets %% for a %, so a Linux job keeps the text as it is.
    monkeypatch.setattr(cli_module, "current_system", lambda: "windows")
    result = runner.invoke(
        app, ["schedule", "--for", "linux", "--state-dir", "/srv/%DATE%", "--out", "i.sh"]
    )
    assert result.exit_code == 0, result.output
    assert '"/srv/%%DATE%%"' in (tmp_path / "i.sh").read_text(encoding="utf-8")


def test_the_python_of_a_windows_job_must_not_have_a_task_scheduler_variable(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(cli_module, "current_system", lambda: "windows")
    monkeypatch.setattr(cli_module.sys, "executable", r"C:\Tools %X%\python.exe")
    monkeypatch.chdir(tmp_path)
    result = CliRunner().invoke(app, ["schedule", "--out", "inst.ps1"])
    assert result.exit_code == 3, result.output
    assert "Task Scheduler reads %NAME%" in " ".join(result.output.split())


@pytest.mark.parametrize("system", ["linux", "windows"])
def test_job_paths_with_a_line_break_are_refused(
    system: str, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    # A line break in a systemd unit starts a new directive.
    monkeypatch.setattr(cli_module, "current_system", lambda: system)
    monkeypatch.chdir(tmp_path)
    name = "inst.ps1" if system == "windows" else "inst.sh"
    runner = CliRunner()
    result = runner.invoke(
        app, ["schedule", "--state-dir", "/srv/a\nExecStartPre=/x", "--out", name]
    )
    assert result.exit_code == 3, result.output
    assert "line break" in " ".join(result.output.split())
    assert not (tmp_path / name).exists()


@pytest.mark.parametrize(("system", "name"), [("linux", "a\rb.sh"), ("windows", "a\rb.ps1")])
def test_installer_paths_with_a_control_character_are_refused(
    system: str, name: str, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    # The terminal drops a carriage return, so the printed command would name another file.
    here_is = "windows" if system == "linux" else "linux"
    monkeypatch.setattr(cli_module, "current_system", lambda: here_is)
    monkeypatch.chdir(tmp_path)
    result = CliRunner().invoke(app, ["schedule", "--for", system, "--out", name])
    assert result.exit_code == 3, result.output
    assert "control character" in " ".join(result.output.split())
    assert list(tmp_path.iterdir()) == []


@pytest.mark.skipif(sys.platform == "win32", reason="Windows file names cannot end in \\")
def test_a_quoted_windows_path_must_not_end_in_a_backslash(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    # "my dir\" -Apply: Windows reads \" as text, so -Apply would become part of the path.
    monkeypatch.setattr(cli_module, "current_system", lambda: "linux")
    monkeypatch.chdir(tmp_path)
    result = CliRunner().invoke(app, ["schedule", "--for", "windows", "--out", "my dir\\"])
    assert result.exit_code == 3, result.output
    assert "closing" in " ".join(result.output.split())
    assert not (tmp_path / "my dir\\").exists()


def test_init_policy_says_when_its_command_is_for_powershell(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(cli_module, "current_system", lambda: "windows")
    runner = CliRunner()
    path = tmp_path / "Backup %DATE%" / "org.toml"
    result = runner.invoke(app, ["init-policy", str(path)], env={"COLUMNS": "40"})
    assert result.exit_code == 0, result.output
    assert path.is_file()
    assert "(in PowerShell: cmd would read %NAME% in this path as a variable)" in result.output
    plain = tmp_path / "50% off" / "org.toml"
    result = runner.invoke(app, ["init-policy", str(plain)], env={"COLUMNS": "40"})
    assert result.exit_code == 0, result.output
    assert "in PowerShell" not in result.output


@pytest.mark.parametrize("platform", ["cygwin", "msys"])
def test_schedule_refuses_a_cygwin_or_msys_python(
    platform: str, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    # Task Scheduler cannot run its POSIX paths, such as /usr/bin/python3.exe.
    monkeypatch.setattr(cli_module, "current_system", lambda: "windows")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(cli_module.sys, "platform", platform)
    result = CliRunner().invoke(app, ["schedule"])
    monkeypatch.undo()
    assert result.exit_code == 3, result.output
    assert "Cygwin or MSYS2" in " ".join(result.output.split())
    assert list(tmp_path.iterdir()) == []


def test_windows_installer_notes_do_not_depend_on_the_printed_command() -> None:
    _, script = generate("windows", ARGV, "03:00", r"C:\ProgramData\dsa")
    assert "as the command that deb-sec-audit printed does" not in script
    assert "or give its full path after\n    -File:" in script
