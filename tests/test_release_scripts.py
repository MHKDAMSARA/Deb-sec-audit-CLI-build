"""The release helper scripts in .github/scripts (changelog notes, PyPI README links)."""

from __future__ import annotations

import importlib.util
import tomllib
from pathlib import Path
from types import ModuleType

import pytest

from deb_sec_audit import __version__

ROOT = Path(__file__).resolve().parent.parent


def load(name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, ROOT / ".github" / "scripts" / f"{name}.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_current_version_is_consistent_and_has_release_notes() -> None:
    pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert pyproject["project"]["version"] == __version__
    notes = load("release_notes").notes((ROOT / "CHANGELOG.md").read_text("utf-8"), __version__)
    assert notes, f"CHANGELOG.md needs a '## [{__version__}]' section before release"


def test_release_notes_pick_one_section() -> None:
    changelog = (
        "# Changelog\n\n## [1.1.0] - 2026-02-01\n\n- new\n\n## [1.0.0] - 2026-01-01\n\n- old\n"
    )
    module = load("release_notes")
    assert module.notes(changelog, "1.1.0") == "- new"
    assert module.notes(changelog, "1.0.0") == "- old"
    assert module.notes(changelog, "2.0.0") is None
    with pytest.raises(SystemExit):
        module.main(["9.9.9", str(ROOT / "CHANGELOG.md")])


def test_pypi_readme_links_are_absolute_and_pinned() -> None:
    text = (
        '<a href="docs/X.md"><img src="docs/real-world-results.svg" alt="p"></a>\n'
        '<img src="docs/img/shot.png" alt="s">\n'
        "See [the guide](docs/RELEASING.md), [a section](#risk-model), "
        "[site](https://example.com) and ![badge](https://img.example/b.svg).\n"
    )
    out = load("pypi_readme").absolutize(text, "owner/repo", "v1.2.3")
    blob = "https://github.com/owner/repo/blob/v1.2.3/"
    assert f'href="{blob}docs/X.md"' in out
    assert (
        'src="https://raw.githubusercontent.com/owner/repo/v1.2.3/docs/real-world-results.png"'
        in out
    )
    assert 'src="https://raw.githubusercontent.com/owner/repo/v1.2.3/docs/img/shot.png"' in out
    assert f"[the guide]({blob}docs/RELEASING.md)" in out
    assert "[a section](#risk-model)" in out
    assert "[site](https://example.com)" in out and "(https://img.example/b.svg)" in out


def test_real_readme_has_no_relative_links_left_for_pypi() -> None:
    import re

    out = load("pypi_readme").absolutize(
        (ROOT / "README.md").read_text(encoding="utf-8"), "owner/repo", "v1"
    )
    relative = re.findall(r"\]\((?!https?://|#|mailto:)[^)]+\)|(?:href|src)=\"(?!https?://|#)", out)
    assert relative == []
