"""CLI behaviour on every platform: banner, version, Windows/macOS handling, Linux path."""

from __future__ import annotations

import io
import json
from pathlib import Path

import pytest
from rich.console import Console
from typer.testing import CliRunner

from deb_sec_audit import __author__, __email__, __version__
from deb_sec_audit import cli as cli_module
from deb_sec_audit.banner import banner_enabled, logo_lines, print_banner, render_banner
from deb_sec_audit.cli import app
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


@pytest.mark.parametrize("system", ["windows", "darwin"])
def test_scan_on_non_linux_explains_and_exits_zero(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, system: str
) -> None:
    monkeypatch.setattr(cli_module, "current_system", lambda: system)
    runner = CliRunner()
    text = runner.invoke(app, ["scan"])
    assert text.exit_code == 0, text.output
    assert "Host security checks run on Linux" in text.output
    assert ("inside WSL" in text.output) == (system == "windows")  # panel text may wrap

    sarif = tmp_path / "out.sarif"
    as_json = runner.invoke(app, ["scan", "--json", "--sarif-out", str(sarif)])
    assert as_json.exit_code == 0
    payload = json.loads(as_json.output)
    assert payload["supported"] is False
    assert payload["host"]["platform"]["system"] == system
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


def test_no_osv_data_distro_skips_cve_with_note(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(cli_module, "current_system", lambda: "linux")
    os_release = tmp_path / "os-release"
    os_release.write_text('ID=fedora\nVERSION_ID=41\nPRETTY_NAME="Fedora Linux 41"\n')
    result = CliRunner().invoke(
        app,
        ["scan", "--no-sshd-t", "--json", "--os-release", str(os_release),
         "--proc-root", str(tmp_path / "p"), "--sys-root", str(tmp_path / "s")],
    )  # fmt: skip
    assert result.exit_code == 0, result.output
    report = json.loads(result.output)
    assert report["cve"] is None
    assert any(
        "OSV publishes no vulnerability data for Fedora Linux 41" in n for n in report["notes"]
    )


def test_global_no_banner_flag_is_accepted() -> None:
    result = CliRunner().invoke(app, ["--no-banner", "diff", "--help"])
    assert result.exit_code == 0
