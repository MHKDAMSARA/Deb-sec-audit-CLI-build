"""Assert the vulnerable lab produced the expected findings (used by `make demo` and CI).

Usage: python verify.py OUT_DIR   (OUT_DIR holds current.json, drift.json, report.sarif)
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

EXPECTED_FAIL = (
    "sysctl.kernel.randomize_va_space",
    "sysctl.kernel.yama.ptrace_scope",
    "sysctl.net.ipv4.ip_forward",
    "sysctl.net.ipv4.conf.all.accept_redirects",
    "sysctl.net.ipv4.tcp_syncookies",
    "sysctl.net.ipv4.conf.all.rp_filter",
    "sysctl.fs.suid_dumpable",
    "ssh.PermitRootLogin",
    "ssh.PasswordAuthentication",
    "ssh.PermitEmptyPasswords",
    "ssh.X11Forwarding",
    "ssh.MaxAuthTries",
    "ssh.ClientAliveInterval",
    "apparmor.enabled",
    "apparmor.enforce",
    "apt.unattended-upgrade",
    "mount./tmp.nodev",
    "mount./tmp.nosuid",
    "mount./tmp.noexec",
    "mount./dev/shm.noexec",
)


def main(out_dir: Path) -> int:
    current = json.loads((out_dir / "current.json").read_text(encoding="utf-8"))
    drift = json.loads((out_dir / "drift.json").read_text(encoding="utf-8"))
    sarif = json.loads((out_dir / "report.sarif").read_text(encoding="utf-8"))

    problems: list[str] = []
    controls = current["controls"]
    for control_id in EXPECTED_FAIL:
        status = controls.get(control_id, {}).get("status")
        if status != "FAIL":
            problems.append(f"{control_id}: expected FAIL, got {status}")
    if not drift["drift"]:
        problems.append("drift was not detected")
    if not any(port["port"] == 22 for port in drift["opened_ports"]):
        problems.append("sshd on port 22 was not reported as a newly opened port")
    run = sarif["runs"][0]
    rule_ids = {rule["id"] for rule in run["tool"]["driver"]["rules"]}
    if sarif.get("version") != "2.1.0" or not run["results"]:
        problems.append("SARIF output is missing or empty")
    missing_rules = {r["ruleId"] for r in run["results"]} - rule_ids
    if missing_rules:
        problems.append(f"SARIF results reference undefined rules: {sorted(missing_rules)}")

    print(f"lab verification: {'FAILED' if problems else 'OK'}")
    print(f"  failed controls: {sum(1 for c in controls.values() if c['status'] == 'FAIL')}")
    print(f"  SARIF results:   {len(run['results'])}")
    for problem in problems:
        print(f"  - {problem}")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(Path(sys.argv[1] if len(sys.argv) > 1 else "/out")))
