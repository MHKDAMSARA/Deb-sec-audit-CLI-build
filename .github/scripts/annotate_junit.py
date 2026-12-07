"""Report failing pytest cases as GitHub Actions error annotations.

Downloading a job log needs admin rights on the repository, but annotations are
public: anyone can see why a test failed on the run page, or through
GET /repos/{owner}/{repo}/check-runs/{job_id}/annotations.

annotate_junit.py REPORT.xml    (written by pytest --junitxml=REPORT.xml)
"""

from __future__ import annotations

import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

#: Keep the end of each traceback, where the failing assertion is.
MAX_MESSAGE = 4000
#: Colour codes, raw or as pytest writes them into XML (ESC is not a valid XML character).
ANSI = re.compile(r"(?:\x1b|#x1B)\[[0-9;]*m")


def escape(text: str, *, property_value: bool = False) -> str:
    """Escape a workflow-command message (or a property such as ``title``)."""
    text = text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    return text.replace(":", "%3A").replace(",", "%2C") if property_value else text


def main(path: str) -> None:
    # Windows writes the ANSI code page to a pipe; a "│" in a failure must not crash this.
    sys.stdout.reconfigure(errors="replace")  # type: ignore[union-attr]
    report = Path(path)
    if not report.is_file():
        print(f"::error title=pytest::no JUnit report at {path}: pytest stopped before writing it")
        return
    failures = 0
    for case in ET.parse(report).iter("testcase"):
        for problem in (*case.findall("failure"), *case.findall("error")):
            failures += 1
            name = ".".join(part for part in (case.get("classname"), case.get("name")) if part)
            detail = "\n".join(part for part in (problem.get("message"), problem.text) if part)
            detail = ANSI.sub("", detail)
            title = escape(name, property_value=True)
            print(f"::error title={title}::{escape(detail[-MAX_MESSAGE:])}")
    print(f"{failures} failing test(s) annotated")


if __name__ == "__main__":
    main(sys.argv[1])
