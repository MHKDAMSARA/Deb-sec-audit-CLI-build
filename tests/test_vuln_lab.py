"""The reproducible vulnerable lab (examples/): fixtures, baseline drift, verifier, Docker/Make."""

from __future__ import annotations

import importlib.util
import json
import re
from pathlib import Path
from types import ModuleType

from conftest import LAB_DIR, FakeRunner
from deb_sec_audit.correlator import correlate
from deb_sec_audit.drift import build_snapshot, diff_snapshots, load_snapshot, save_snapshot
from deb_sec_audit.hardening import (
    FAIL,
    PASS,
    HardeningReport,
    ListeningSocket,
    run_hardening_audit,
)
from deb_sec_audit.remediate import generate_script
from deb_sec_audit.sarif import build_sarif, write_sarif
from test_sarif import assert_valid_sarif

REPO = LAB_DIR.parent.parent


def load_verifier() -> ModuleType:
    spec = importlib.util.spec_from_file_location("lab_verify", LAB_DIR / "verify.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def lab_report() -> HardeningReport:
    return run_hardening_audit(
        proc_root=LAB_DIR / "proc",
        sys_root=LAB_DIR / "sys",
        sshd_config=LAB_DIR / "etc" / "ssh" / "sshd_config",
        apt_dir=LAB_DIR / "etc" / "apt",
        unattended_bin=LAB_DIR / "not-installed",
        suid_dirs=[],
        runner=FakeRunner({}),
        root=LAB_DIR,
    )


def test_lab_fixtures_fail_expected_controls() -> None:
    report = lab_report()
    checks = {c.control_id: c for c in report.checks}
    for control_id in load_verifier().EXPECTED_FAIL:
        assert checks[control_id].status == FAIL, control_id
    assert checks["apt.update-package-lists"].status == PASS
    assert checks["mount./dev/shm.nodev"].status == PASS
    password = checks["ssh.PasswordAuthentication"]
    assert password.actual == "yes"  # the drop-in wins over the main file's "no"
    assert password.evidence.endswith("sshd_config.d/50-lab-cloud.conf:2")
    assert report.category_pass_ratio("kernel") == 0.0


def test_lab_baseline_stays_in_sync_and_detects_drift() -> None:
    baseline = load_snapshot(LAB_DIR / "baseline.json")
    current = build_snapshot(lab_report(), None, hostname="vuln-lab.example")
    assert set(baseline["controls"]) == set(current["controls"])
    drift = diff_snapshots(baseline, current)
    regressed = {c.control_id for c in drift.control_changes if c.kind == "regressed"}
    assert set(load_verifier().EXPECTED_FAIL) <= regressed
    assert [p["key"] for p in drift.closed_ports] == ["tcp/192.0.2.10:22"]
    assert drift.has_drift


def test_lab_verifier_accepts_expected_artefacts(tmp_path: Path) -> None:
    report = lab_report()
    report.sockets = [ListeningSocket("tcp", "0.0.0.0", 22, "sshd", 100)]  # as in the container
    current = build_snapshot(report, None, hostname="vuln-lab.example")
    save_snapshot(current, tmp_path / "current.json")
    drift = diff_snapshots(load_snapshot(LAB_DIR / "baseline.json"), current)
    (tmp_path / "drift.json").write_text(json.dumps(drift.to_dict()), encoding="utf-8")
    sarif = build_sarif(report, None, correlate([], report.sockets, None), hostname="vuln-lab")
    assert_valid_sarif(sarif)
    write_sarif(sarif, tmp_path / "report.sarif")
    assert load_verifier().main(tmp_path) == 0


def test_lab_remediation_covers_auto_fixable_findings() -> None:
    script = generate_script(lab_report().checks)
    assert "kernel.randomize_va_space = 2" in script
    assert "PasswordAuthentication no" in script
    assert "backup /etc/apt/apt.conf.d/99zz-deb-sec-audit-auto-upgrades" in script
    assert (
        'printf \'APT::Periodic::Update-Package-Lists "1";\\n'
        'APT::Periodic::Unattended-Upgrade "1";\''
    ) in script
    assert "[mount./tmp.noexec]" in script  # manual-review guidance
    assert "[apparmor.enabled]" in script


def test_dockerfile_copy_sources_exist() -> None:
    dockerfile = (REPO / "examples" / "Dockerfile.vuln-lab").read_text(encoding="utf-8")
    assert "FROM ubuntu:22.04" in dockerfile
    sources = []
    for line in dockerfile.splitlines():
        if line.startswith("COPY ") and "--from=" not in line:
            sources += line.split()[1:-1]
    assert sources, "no COPY instructions found"
    for source in sources:
        assert (REPO / source.rstrip("/")).exists(), source
    assert "--proc-root" in (LAB_DIR / "demo.sh").read_text(encoding="utf-8")


def test_makefile_targets_use_tab_recipes() -> None:
    makefile = (REPO / "Makefile").read_text(encoding="utf-8")
    targets = set(re.findall(r"^([a-zA-Z_-]+):", makefile, re.MULTILINE))
    assert {"test", "lint", "demo"} <= targets
    for line in makefile.splitlines():
        if line.startswith(" ") and line.strip():
            raise AssertionError(f"recipe line indented with spaces: {line!r}")
    assert "\tdocker build -f examples/Dockerfile.vuln-lab" in makefile


def test_lab_text_files_use_lf_line_endings() -> None:
    for path in [LAB_DIR / "demo.sh", LAB_DIR / "verify.py", REPO / "Makefile"]:
        assert b"\r\n" not in path.read_bytes(), path
