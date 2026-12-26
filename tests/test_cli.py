"""CLI behaviour on every platform: banner, version, Windows/macOS handling, Linux path."""

from __future__ import annotations

import io
import json
import re
from pathlib import Path

import pytest
from rich.console import Console
from typer.testing import CliRunner

import test_macos
import test_os_cve
import test_windows
from deb_sec_audit import __author__, __email__, __version__
from deb_sec_audit import cli as cli_module
from deb_sec_audit.banner import banner_enabled, logo_lines, print_banner, render_banner
from deb_sec_audit.cli import app
from deb_sec_audit.macos_cve import scan_macos
from deb_sec_audit.windows_cve import scan_windows
from test_sarif import assert_valid_sarif

AUTHOR = f"{__author__} <{__email__}>"


def render(width: int) -> str:
    buffer = io.StringIO()
    console = Console(
        file=buffer, force_terminal=True, width=width, color_system=None, legacy_windows=False
    )
    print_banner(console)
    return buffer.getvalue()


def test_author_metadata() -> None:
    assert __author__ == "Kemal Damsara"
    assert __email__ == "kemaldamsara2001@gmail.com"


def test_banner_block_letters_and_author() -> None:
    text = render(100)
    assert logo_lines()[0] in text
    assert f"v{__version__}" in text
    assert AUTHOR in text
    lines = logo_lines()
    assert len(lines) == 6 and len({len(line) for line in lines}) == 1


def test_banner_compact_on_narrow_terminals() -> None:
    text = render(40)
    assert logo_lines()[0] not in text
    assert f"deb-sec-audit v{__version__}" in text
    assert __email__ in text
    assert "deb-sec-audit" in render_banner(40).plain


def test_banner_only_for_interactive_terminals(monkeypatch: pytest.MonkeyPatch) -> None:
    terminal = Console(file=io.StringIO(), force_terminal=True)
    piped = Console(file=io.StringIO(), force_terminal=False)
    monkeypatch.delenv("DEB_SEC_AUDIT_NO_BANNER", raising=False)
    assert banner_enabled(terminal)
    assert not banner_enabled(piped)
    assert not banner_enabled(terminal, disabled=True)
    monkeypatch.setenv("DEB_SEC_AUDIT_NO_BANNER", "1")
    assert not banner_enabled(terminal)


def test_version_shows_author() -> None:
    result = CliRunner().invoke(app, ["--version"])
    assert result.exit_code == 0
    assert f"deb-sec-audit {__version__}" in result.output
    assert AUTHOR in result.output


def test_bare_command_prints_help_without_banner_when_piped() -> None:
    result = CliRunner().invoke(app, [])
    assert result.exit_code == 0
    assert "scan" in result.output and "diff" in result.output
    assert logo_lines()[0] not in result.output  # CliRunner output is not a terminal


@pytest.mark.parametrize("args", [["--help"], ["scan", "--help"], ["schedule", "--help"]])
def test_help_shows_no_value_for_flags_and_posix_defaults(args: list[str]) -> None:
    result = CliRunner().invoke(app, args, env={"COLUMNS": "200"})
    assert result.exit_code == 0, result.output
    # typer colours its help on GitHub Actions, and "--force" comes out as "-" + "-force".
    text = re.sub(r"\x1b\[[0-9;]*m", "", result.output)
    assert "<bool>" not in text  # typer 0.29 shows it after every flag
    if args[0] == "scan":
        assert "Alternate /proc tree" in text and "Alternate /sys tree" in text
        assert "\\proc" not in text and "\\sys" not in text  # a Windows Path
    if args[0] == "schedule":
        assert "--force" in text


def test_scan_on_windows_runs_native_controls(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    report = test_windows.failing_report()
    fake = test_os_cve.FakeAdvisories()
    monkeypatch.setattr(cli_module, "current_system", lambda: "windows")
    monkeypatch.setattr(cli_module, "run_windows_audit", lambda **_: report)
    monkeypatch.setattr(
        cli_module,
        "scan_windows",
        lambda target, cache, offline=False: scan_windows(
            target, cache, client=fake.client(), offline=offline
        ),
    )
    runner = CliRunner()

    text = runner.invoke(app, ["scan"], env={"COLUMNS": "200"})
    assert text.exit_code == 0, text.output
    assert "Windows 11 Pro 24H2" in text.output
    assert "win.firewall.public" in text.output
    assert "Kernel CIS" not in text.output
    assert "Microsoft patch level:" in text.output and "1 update(s) missing" in text.output
    assert "KB5000300 (2026-Nov, build 10.0.26100.3000)" in text.output
    assert "Component" in text.output and "Windows SMB Server" in text.output

    sarif = tmp_path / "out.sarif"
    baseline = tmp_path / "base.json"
    script = tmp_path / "fix.ps1"
    args = ["scan", "--json", "--sarif-out", str(sarif), "--save-baseline", str(baseline)]
    result = runner.invoke(app, [*args, "--remediate-out", str(script)])
    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    platform = payload["host"]["platform"]
    assert platform["supported"] is True and platform["family"] == "windows"
    assert platform["version_id"] == "10.0.26100.2605"
    assert payload["host"]["os"] == "Windows 11 Pro 24H2 (build 26100.2605)"
    cve = payload["cve"]
    assert cve["source"] == "msrc" and payload["host"]["ecosystem"] == cve["ecosystem"]
    assert cve["os_patch"]["missing_updates"] == ["KB5000300 (2026-Nov, build 10.0.26100.3000)"]
    assert cve["exploited_cves"] == ["CVE-2026-0302"]
    assert payload["correlation"]["counts"]["CRITICAL"] >= 2
    assert any("PowerShell remediation script" in note for note in payload["notes"])

    doc = json.loads(sarif.read_text(encoding="utf-8"))
    assert_valid_sarif(doc)
    uris = {
        r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        for r in doc["runs"][0]["results"]
    }
    assert "HKLM/SYSTEM/CurrentControlSet/Control/Lsa" in uris
    assert "HKLM/SOFTWARE/Microsoft/Windows%20NT/CurrentVersion" in uris  # OS CVEs
    assert doc["runs"][0]["properties"]["distro"] == "windows"

    snapshot = json.loads(baseline.read_text(encoding="utf-8"))
    assert snapshot["host"]["family"] == "windows"
    assert "win.uac.enabled" in snapshot["controls"]
    assert snapshot["cve_scanned"] is True
    assert "Windows SMB Server::CVE-2026-0301" in snapshot["vulnerabilities"]
    assert script.read_bytes().startswith(b"\xef\xbb\xbf#Requires -Version 5.1")
    assert "[os.updates]" in script.read_text(encoding="utf-8-sig")


def test_windows_remediation_note_suggests_ps1_extension(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(cli_module, "current_system", lambda: "windows")
    monkeypatch.setattr(cli_module, "run_windows_audit", lambda **_: test_windows.failing_report())
    result = CliRunner().invoke(
        app, ["scan", "--json", "--remediate-out", str(tmp_path / "remediate.sh")]
    )
    assert result.exit_code == 0, result.output
    assert any("save it as .ps1" in note for note in json.loads(result.output)["notes"])


def test_scan_on_macos_runs_native_controls(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    root = test_macos.hardened_root(tmp_path / "root")
    calls: list[bool] = []

    def fake_audit(*, use_sshd_t: bool = True, **_: object) -> object:
        calls.append(use_sshd_t)
        return test_macos.audit(root, is_root=False)

    fake = test_os_cve.FakeAdvisories()
    monkeypatch.setattr(cli_module, "current_system", lambda: "darwin")
    monkeypatch.setattr(cli_module, "run_macos_audit", fake_audit)
    monkeypatch.setattr(
        cli_module,
        "scan_macos",
        lambda target, cache, offline=False: scan_macos(
            target, cache, client=fake.client(), offline=offline
        ),
    )
    sarif = tmp_path / "out.sarif"
    script = tmp_path / "remediate.sh"
    result = CliRunner().invoke(
        app,
        [
            "scan",
            "--json",
            "--no-sshd-t",
            "--sarif-out",
            str(sarif),
            "--remediate-out",
            str(script),
        ],
    )
    assert result.exit_code == 0, result.output
    assert calls == [False]
    payload = json.loads(result.output)
    assert payload["host"]["platform"]["family"] == "macos"
    assert payload["host"]["os"] == "macOS 15.3.2 (24D81)"
    assert payload["hardening"]["score"] == 100.0
    cve = payload["cve"]
    assert cve["source"] == "apple" and cve["os_patch"]["product"] == "macOS Sequoia 15"
    assert cve["os_patch"]["missing_updates"] == ["macOS Sequoia 15.8", "macOS Sequoia 15.4"]
    assert any("Not running as root" in note for note in payload["hardening"]["notes"])
    assert_valid_sarif(json.loads(sarif.read_text(encoding="utf-8")))
    assert script.read_text(encoding="utf-8").startswith("#!/usr/bin/env bash")
    assert "[os.updates]" in script.read_text(encoding="utf-8")


def test_scan_on_unsupported_os_explains_and_exits_zero(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(cli_module, "current_system", lambda: "freebsd14")
    runner = CliRunner()
    text = runner.invoke(app, ["scan"])
    assert text.exit_code == 0, text.output
    assert "Host security checks run on Linux, Windows and macOS" in " ".join(text.output.split())

    sarif = tmp_path / "out.sarif"
    as_json = runner.invoke(app, ["scan", "--json", "--sarif-out", str(sarif)])
    assert as_json.exit_code == 0
    payload = json.loads(as_json.output)
    assert payload["supported"] is False
    assert payload["host"]["platform"]["system"] == "freebsd14"
    doc = json.loads(sarif.read_text(encoding="utf-8"))
    assert_valid_sarif(doc)
    assert doc["runs"][0]["results"] == []


def test_scan_linux_path_reports_distro_family(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(cli_module, "current_system", lambda: "linux")
    os_release = tmp_path / "os-release"
    os_release.write_text('ID="rocky"\nVERSION_ID="9.5"\nPRETTY_NAME="Rocky Linux 9.5"\n')
    result = CliRunner().invoke(
        app,
        [
            "scan",
            "--skip-cve",
            "--no-sshd-t",
            "--json",
            "--os-release",
            str(os_release),
            "--proc-root",
            str(tmp_path / "proc"),
            "--sys-root",
            str(tmp_path / "sys"),
        ],
    )
    assert result.exit_code == 0, result.output
    report = json.loads(result.output)
    platform = report["host"]["platform"]
    assert (platform["family"], platform["package_manager"]) == ("rhel", "rpm")
    assert platform["ecosystems"] == ["Rocky Linux:9"]
    ids = {check["control_id"] for check in report["hardening"]["checks"]}
    assert {"selinux.enabled", "dnf.automatic-updates"} <= ids
    assert not any(cid.startswith(("apparmor.", "apt.")) for cid in ids)


def test_fix_script_leaves_a_waived_passing_control_alone(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    # A Docker host: forwarding on, so ICMP redirects pass and the waiver for them does
    # not change their status. Turning forwarding off must still leave them alone.
    monkeypatch.setattr(cli_module, "current_system", lambda: "linux")
    os_release = tmp_path / "os-release"
    os_release.write_text('ID=ubuntu\nVERSION_ID="24.04"\nPRETTY_NAME="Ubuntu 24.04"\n')
    for key, value in {
        "net/ipv4/ip_forward": "1",
        "net/ipv4/conf/all/accept_redirects": "0",
        "net/ipv4/conf/default/accept_redirects": "1",
    }.items():
        path = tmp_path / "proc" / "sys" / key
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(f"{value}\n", encoding="utf-8")
    policy = tmp_path / "org.toml"
    policy.write_text(
        '[[waivers]]\nid = "sysctl.net.ipv4.conf.all.accept_redirects"\n'
        'reason = "lab router"\nexpires = 2099-01-01\n',
        encoding="utf-8",
    )
    script = tmp_path / "remediate.sh"
    result = CliRunner().invoke(
        app,
        [
            "scan",
            "--skip-cve",
            "--no-sshd-t",
            "--json",
            "--os-release",
            str(os_release),
            "--proc-root",
            str(tmp_path / "proc"),
            "--sys-root",
            str(tmp_path / "sys"),
            "--policy",
            str(policy),
            "--remediate-out",
            str(script),
        ],
    )
    assert result.exit_code == 0, result.output
    checks = {c["control_id"]: c for c in json.loads(result.output)["hardening"]["checks"]}
    assert checks["sysctl.net.ipv4.conf.all.accept_redirects"]["status"] == "PASS"
    text = script.read_text(encoding="utf-8")
    assert "net.ipv4.ip_forward = 0" in text
    assert "net.ipv4.conf.all.accept_redirects = 0" not in text
    assert "accept_redirects is left as it is" in text


def test_no_osv_data_distro_skips_cve_with_note(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(cli_module, "current_system", lambda: "linux")
    os_release = tmp_path / "os-release"
    os_release.write_text('ID=fedora\nVERSION_ID=41\nPRETTY_NAME="Fedora Linux 41"\n')
    result = CliRunner().invoke(
        app,
        [
            "scan",
            "--no-sshd-t",
            "--json",
            "--os-release",
            str(os_release),
            "--proc-root",
            str(tmp_path / "p"),
            "--sys-root",
            str(tmp_path / "s"),
        ],
    )
    assert result.exit_code == 0, result.output
    report = json.loads(result.output)
    assert report["cve"] is None
    assert any(
        "OSV publishes no vulnerability data for Fedora Linux 41" in n for n in report["notes"]
    )


def test_global_no_banner_flag_is_accepted() -> None:
    result = CliRunner().invoke(app, ["--no-banner", "diff", "--help"])
    assert result.exit_code == 0
