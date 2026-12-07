"""Make README links absolute for the PyPI project page (run on the CI checkout only).

GitHub resolves relative links such as ``CONTRIBUTING.md``; PyPI does not.
Links point at the release tag, so the PyPI page always matches its release.

pypi_readme.py OWNER/REPO REF [README.md]
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

#: Relative targets only: not absolute URLs, in-page anchors or mail links.
_RELATIVE = r"(?!https?://|#|mailto:)"


def absolutize(text: str, repo: str, ref: str) -> str:
    blob = f"https://github.com/{repo}/blob/{ref}/"
    raw = f"https://raw.githubusercontent.com/{repo}/{ref}/"
    text = re.sub(rf'src="{_RELATIVE}([^"]+)"', lambda m: f'src="{raw}{m.group(1)}"', text)
    text = re.sub(rf"\]\({_RELATIVE}([^)\s]+)\)", lambda m: f"]({blob}{m.group(1)})", text)
    return re.sub(rf'href="{_RELATIVE}([^"]+)"', lambda m: f'href="{blob}{m.group(1)}"', text)


def main(argv: list[str]) -> None:
    if len(argv) < 2:
        raise SystemExit(__doc__)
    path = Path(argv[2] if len(argv) > 2 else "README.md")
    path.write_text(absolutize(path.read_text(encoding="utf-8"), argv[0], argv[1]), "utf-8")


if __name__ == "__main__":
    main(sys.argv[1:])
