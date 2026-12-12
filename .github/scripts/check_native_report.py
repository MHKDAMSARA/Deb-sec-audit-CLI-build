"""CI checks for native scans and fix scripts (run on GitHub-hosted runners).

check_native_report.py report REPORT.json SARIF.json SCHEMA.json
    The report comes from this OS's native auditor: the platform is supported,
    enough controls were evaluated, sockets were collected, and the SARIF file
    validates against the OASIS SARIF 2.1.0 schema.

check_native_report.py compare BEFORE.json AFTER.json SCRIPT
    After applying the remediation SCRIPT on the throwaway runner (Windows,
    macOS or Linux), every
    control the script fixes immediately (no restart needed) and that failed
    before must now pass, unless the script left it for manual review (a
    configuration profile or Group Policy owns it). No control may regress.

check_native_report.py offline ONLINE.json OFFLINE.json
    A scan with --offline (cache only) finds the same OS patch level and the
    same CVEs as the online scan before it.

On GitHub Actions the results are also written as annotations (a notice with
every control, an error on failure): job logs need admin rights to download,
annotations are public.
"""

from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path
from typing import Any

FAMILY = {"win32": "windows", "darwin": "macos", "linux": "linux"}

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
#: Linux: the sysctl drop-in (sysctl --system), the sshd drop-in and the APT drop-in.
LINUX_FIXED_PREFIXES = ("sysctl.", "ssh.", "apt.")


def fixed_at_once(family: str, control: str) -> bool:
    """Whether the remediation script fixes ``control`` without a restart."""
    if family == "linux":
        return control.startswith(LINUX_FIXED_PREFIXES)
    return control in FIXED_IMMEDIATELY[family]


def load(path: str) -> dict[str, Any]:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def annotate(level: str, title: str, message: str) -> None:
    """A GitHub Actions annotation (``notice`` or ``error``); nothing elsewhere."""
    if os.environ.get("GITHUB_ACTIONS") == "true":
        text = message.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
        print(f"::{level} title={title}::{text}")


def fail(message: str) -> None:
    print(f"FAIL: {message}")
    annotate("error", "check_native_report", message)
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
    rows = [
        f"{c['status']:4} {c['control_id']:34} {c['actual']}  [{c.get('evidence', '')}]"
        for c in checks
    ]
    print("\n".join(f"  {row}" for row in rows))
    evaluated = [c for c in checks if c["status"] != "SKIP"]
    summary = (
        f"{report['host']['os']}: score {report['hardening']['score']}, {len(evaluated)} "
        f"evaluated, {len(report['hardening']['sockets'])} sockets"
    )
    cve = report.get("cve") or {}
    patch = cve.get("os_patch") or {}
    cve_lines = os_cve_lines(cve, patch)
    notes = [f"note: {n}" for n in report.get("notes", []) + report["hardening"].get("notes", [])]
    annotate("notice", f"native audit ({family})", "\n".join([summary, *cve_lines, *rows, *notes]))
    print("\n".join(cve_lines))
    if len(checks) < 16 or len(evaluated) < 12:
        fail(f"only {len(evaluated)} of {len(checks)} controls evaluated")
    if not report["hardening"]["sockets_available"]:
        fail("listening sockets were not collected")
    if not patch.get("latest"):
        fail(f"the {family} OS CVE scan returned no patch data: {cve.get('errors') or cve}")
    if cve.get("errors"):  # a vendor feed hiccup is worth seeing, not failing CI for
        annotate("warning", "OS CVE scan", "\n".join(cve["errors"]))
    print(summary)

    sarif = load(sarif_path)
    jsonschema.Draft7Validator(load(schema_path)).validate(sarif)
    failed = sum(1 for c in checks if c["status"] == "FAIL")
    advisories = sum(len(f["vulnerabilities"]) for f in cve.get("findings", []))
    results = len(sarif["runs"][0]["results"])
    if results != failed + advisories:
        fail(
            f"SARIF has {results} results for {failed} failed controls and "
            f"{advisories} OS advisories"
        )
    print(f"SARIF valid: {results} results")


def os_cve_lines(cve: dict[str, Any], patch: dict[str, Any]) -> list[str]:
    """Patch level, missing updates and CVE totals of a Windows/macOS scan."""
    if not patch:
        return ["OS CVE scan: not run"]
    state = "up to date" if patch.get("up_to_date") else "MISSING UPDATES"
    lines = [
        f"{patch.get('vendor')} patch level: {patch.get('product')} {patch.get('installed')}"
        f" -> latest {patch.get('latest')} ({patch.get('latest_update')}, "
        f"{patch.get('latest_release')}): {state}; supported={patch.get('supported')}"
    ]
    if patch.get("missing_updates"):
        lines.append(f"missing: {', '.join(patch['missing_updates'])}")
    severity = cve.get("severity_counts") or {}
    counts = " ".join(
        f"{label}:{severity.get(level, 0)}"
        for label, level in (
            ("C", "CRITICAL"),
            ("H", "HIGH"),
            ("M", "MEDIUM"),
            ("L", "LOW"),
            ("?", "UNKNOWN"),
        )
    )
    exploited = ", ".join(cve.get("exploited_cves") or []) or "none"
    lines.append(
        f"OS CVEs not yet fixed: {cve.get('unique_cves', 0)} ({counts}); "
        f"exploited in the wild: {exploited}"
    )
    return lines


def manual_controls(script_path: str) -> set[str]:
    """Controls the script lists for manual review, e.g. a setting a profile or GPO owns."""
    text = Path(script_path).read_text(encoding="utf-8-sig")
    _fixes, _sep, manual = text.partition("# Manual review required")
    return set(re.findall(r"^#\s+\[([\w.-]+)\]", manual, re.MULTILINE))


def compare(before_path: str, after_path: str, script_path: str) -> None:
    before, after = statuses(load(before_path)), statuses(load(after_path))
    family = FAMILY[sys.platform]
    manual = manual_controls(script_path)
    fixed = sorted(
        c
        for c, status in before.items()
        if status == "FAIL" and fixed_at_once(family, c) and c not in manual
    )
    still_failing = [c for c in fixed if after.get(c) != "PASS"]
    regressed = sorted(c for c, s in before.items() if s == "PASS" and after.get(c) == "FAIL")
    changed = [
        f"{c}: {before.get(c)} -> {after.get(c)}"
        for c in sorted(after)
        if before.get(c) != after.get(c)
    ]
    annotate(
        "notice",
        f"remediation round trip ({family})",
        "\n".join(
            [
                f"fixable at once: {', '.join(fixed) or '(none)'}",
                f"left for manual review: {', '.join(sorted(manual)) or '(none)'}",
                *changed,
            ]
        ),
    )
    print("failing before, fixable at once:", ", ".join(fixed) or "(none)")
    for line in changed:
        print(f"  {line}")
    if still_failing:
        fail(f"remediation did not fix: {', '.join(still_failing)}")
    if regressed:
        fail(f"remediation regressed: {', '.join(regressed)}")
    print("remediation round trip OK")


def advisories(report: dict[str, Any]) -> set[str]:
    cve = report.get("cve") or {}
    return {
        f"{f['package']}::{v['id']}" for f in cve.get("findings", []) for v in f["vulnerabilities"]
    }


def check_offline(online_path: str, offline_path: str) -> None:
    online, offline = load(online_path), load(offline_path)
    cve = offline.get("cve") or {}
    if not cve.get("offline"):
        fail("the second scan did not run in offline mode")
    if cve.get("errors"):
        fail(f"offline scan errors: {cve['errors']}")
    patch_on = (online.get("cve") or {}).get("os_patch")
    if cve.get("os_patch") != patch_on:
        fail(f"offline patch level differs: {cve.get('os_patch')} != {patch_on}")
    found_on, found_off = advisories(online), advisories(offline)
    if found_on != found_off:
        fail(f"offline CVEs differ: {sorted(found_on ^ found_off)[:10]}")
    message = f"offline re-scan from cache matches the online scan ({len(found_on)} advisories)"
    print(message)
    annotate("notice", "offline scan", message)


def main(argv: list[str]) -> None:
    if len(argv) == 4 and argv[0] == "report":
        check_report(*argv[1:])
    elif len(argv) == 4 and argv[0] == "compare":
        compare(*argv[1:])
    elif len(argv) == 3 and argv[0] == "offline":
        check_offline(*argv[1:])
    else:
        fail(__doc__ or "usage")


if __name__ == "__main__":
    main(sys.argv[1:])
