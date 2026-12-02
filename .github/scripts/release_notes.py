"""Print the CHANGELOG.md section of one version (the GitHub Release notes).

release_notes.py VERSION [CHANGELOG.md]

Exits non-zero when the changelog has no section for VERSION, so a release cannot
go out without notes.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path


def notes(changelog: str, version: str) -> str | None:
    pattern = rf"^## \[{re.escape(version)}\][^\n]*\n(.*?)(?=^## \[|\Z)"
    match = re.search(pattern, changelog, re.MULTILINE | re.DOTALL)
    return match.group(1).strip() if match else None


def main(argv: list[str]) -> None:
    if not argv:
        raise SystemExit(__doc__)
    version = argv[0].removeprefix("v")
    path = Path(argv[1] if len(argv) > 1 else "CHANGELOG.md")
    section = notes(path.read_text(encoding="utf-8"), version)
    if not section:
        raise SystemExit(f"{path} has no section for {version}")
    print(section)


if __name__ == "__main__":
    main(sys.argv[1:])
