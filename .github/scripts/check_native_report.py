"""CI checks for native Windows and macOS scans (run on GitHub-hosted runners).

check_native_report.py report REPORT.json SARIF.json SCHEMA.json
    The report comes from this OS's native auditor: the platform is supported,
    enough controls were evaluated, sockets were collected, and the SARIF file
    validates against the OASIS SARIF 2.1.0 schema.

check_native_report.py compare BEFORE.json AFTER.json
    After applying the remediation script on the throwaway runner, every
    control the script fixes immediately (no restart needed) and that failed
    before must now pass, and no control may regress.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

FAMILY = {"win32": "windows", "darwin": "macos"}

#: Controls whose fix takes effect at once (registry, net accounts, defaults, socketfilterfw).
FIXED_IMMEDIATELY = {
    "windows": {
        "win.firewall.domain",
        "win.firewall.private",
        "win.firewall.public",
        "win.rdp.nla",
        "win.uac.admin-prompt",
        "win.uac.secure-desktop",
        "win.credentials.wdigest",
        "win.accounts.guest",
        "win.password.min-length",
        "win.lockout.threshold",
    },
    "macos": {
        "mac.firewall",
        "mac.firewall.stealth",
        "mac.updates.check",
        "mac.updates.download",
        "mac.updates.security",
        "mac.updates.macos",
        "mac.accounts.guest",
        "mac.accounts.autologin",
    },
}


def load(path: str) -> dict[str, Any]:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def fail(message: str) -> None:
    print(f"FAIL: {message}")
    raise SystemExit(1)


def statuses(report: dict[str, Any]) -> dict[str, str]:
    return {c["control_id"]: c["status"] for c in report["hardening"]["checks"]}


def check_report(report_path: str, sarif_path: str, schema_path: str) -> None:
    import jsonschema  # installed by the workflow

    report = load(report_path)
    platform = report["host"]["platform"]
    family = FAMILY.get(sys.platform)
    if platform.get("supported") is not True or platform.get("family") != family:
        fail(f"expected a supported {family} report, got {platform}")
    checks = report["hardening"]["checks"]
    for check in checks:
        print(f"  {check['status']:4} {check['control_id']:34} {check['actual']}")
    evaluated = [c for c in checks if c["status"] != "SKIP"]
    if len(checks) < 16 or len(evaluated) < 12:
        fail(f"only {len(evaluated)} of {len(checks)} controls evaluated")
    if not report["hardening"]["sockets_available"]:
        fail("listening sockets were not collected")
    print(
        f"{report['host']['os']}: score {report['hardening']['score']}, {len(evaluated)} "
        f"evaluated, {len(report['hardening']['sockets'])} sockets"
    )

    sarif = load(sarif_path)
    jsonschema.Draft7Validator(load(schema_path)).validate(sarif)
    failed = sum(1 for c in checks if c["status"] == "FAIL")
    results = len(sarif["runs"][0]["results"])
    if results != failed:
        fail(f"SARIF has {results} results for {failed} failed controls")
    print(f"SARIF valid: {results} results")


def compare(before_path: str, after_path: str) -> None:
    before, after = statuses(load(before_path)), statuses(load(after_path))
    family = FAMILY[sys.platform]
    fixed = sorted(c for c in FIXED_IMMEDIATELY[family] if before.get(c) == "FAIL")
    still_failing = [c for c in fixed if after.get(c) != "PASS"]
    regressed = sorted(c for c, s in before.items() if s == "PASS" and after.get(c) == "FAIL")
    print("failing before, fixable at once:", ", ".join(fixed) or "(none)")
    if still_failing:
        fail(f"remediation did not fix: {', '.join(still_failing)}")
    if regressed:
        fail(f"remediation regressed: {', '.join(regressed)}")
    print("remediation round trip OK")


def main(argv: list[str]) -> None:
    if len(argv) == 4 and argv[0] == "report":
        check_report(*argv[1:])
    elif len(argv) == 3 and argv[0] == "compare":
        compare(*argv[1:])
    else:
        fail(__doc__ or "usage")


if __name__ == "__main__":
    main(sys.argv[1:])
