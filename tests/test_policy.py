"""Policy files: validation, thresholds, switched-off controls and waivers."""

from __future__ import annotations

from datetime import date
from pathlib import Path

import pytest

import test_macos
import test_windows
from conftest import ok, write_tree
from deb_sec_audit.correlator import correlate
from deb_sec_audit.cve_scanner import CVEScanResult, PackageFinding, Vulnerability
from deb_sec_audit.hardening import (
    FAIL,
    PASS,
    SKIP,
    WAIVED,
    CheckResult,
    HardeningReport,
    Limits,
    check_sshd,
    compute_score,
)
from deb_sec_audit.policy import (
    TEMPLATE,
    PolicyError,
    apply_policy,
    load_policy,
    parse_policy,
)
from deb_sec_audit.remediate import generate_script
from deb_sec_audit.remediate_windows import generate_powershell_script
from deb_sec_audit.sarif import build_sarif
from deb_sec_audit.windows import evaluate_windows
from test_sarif import assert_valid_sarif

TODAY = date(2026, 12, 1)

POLICY = """
[limits]
password_min_length = 12
lockout_threshold_max = 10

[controls]
disabled = ["win.accounts.*", "ssh.X11Forwarding"]

[[waivers]]
id = "win.bitlocker.system"
reason = "Windows Home edition: no BitLocker on this lab laptop"
expires = 2027-03-31
owner = "it-team"

[[waivers]]
id = "CVE-2026-0001"
reason = "Vendor fix breaks the line-of-business app; isolated VLAN"
expires = 2026-12-10

[[waivers]]
id = "win.rdp.nla"
reason = "Expired exception that must not hide the finding"
expires = "2026-11-30"

[[waivers]]
id = "mac.filevault"
reason = "Mac fleet entry in the shared policy file"
expires = 2027-01-31
"""


def control(control_id: str, status: str = FAIL, severity: str = "HIGH") -> CheckResult:
    return CheckResult(control_id, "test", control_id, "on", "off", status, severity=severity)


def report_with(*checks: CheckResult) -> HardeningReport:
    return HardeningReport(checks=list(checks))


# --------------------------------------------------------------------------------------
# Loading and validation
# --------------------------------------------------------------------------------------


def test_policy_loads_limits_disabled_and_waivers() -> None:
    policy = parse_policy(POLICY, path="org.toml")
    assert policy.limits == Limits(password_min_length=12, lockout_threshold_max=10)
    assert policy.disabled == ("win.accounts.*", "ssh.X11Forwarding")
    assert [w.target for w in policy.waivers] == [
        "win.bitlocker.system",
        "CVE-2026-0001",
        "win.rdp.nla",
        "mac.filevault",
    ]
    assert policy.waivers[2].expires == date(2026, 11, 30)  # quoted dates work too
    assert policy.waivers[0].owner == "it-team"
    assert len(policy.sha256) == 64 and policy.path == "org.toml"


def test_template_is_a_valid_policy_with_default_limits() -> None:
    policy = parse_policy(TEMPLATE)
    assert policy.limits == Limits() and policy.disabled == () and policy.waivers == ()


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("[limit]\npassword_min_length = 12", "unknown section(s) limit"),
        ("[limits]\npasword_min_length = 12", "unknown limit(s) pasword_min_length"),
        ("[limits]\npassword_min_length = 0", "from 1 to 128"),
        ("[limits]\npassword_min_length = true", "whole number"),
        ("[limits]\npassword_min_length = 12.5", "whole number"),
        ("[controls]\ndisable = ['x']", "unknown key(s) in [controls]: disable"),
        ("[controls]\ndisabled = 'win.x'", "must be a list of control ids"),
        ("[[waivers]]\nreason = 'a long enough reason'\nexpires = 2027-01-01", "'id'"),
        ("[[waivers]]\nid = 'x'\nreason = 'short'\nexpires = 2027-01-01", "explain the accepted"),
        ("[[waivers]]\nid = 'x'\nreason = 'a long enough reason'", "'expires' is required"),
        ("[[waivers]]\nid = 'x'\nreason = 'a long enough reason'\nexpires = 'soon'", "a date"),
        (
            "[[waivers]]\nid = 'x'\nreason = 'a long enough reason'\n"
            "expires = 2027-01-01\nby = 'me'",
            "unknown key(s) by",
        ),
        ("not = = toml", "not valid TOML"),
    ],
)
def test_invalid_policies_are_rejected_with_a_clear_message(text: str, message: str) -> None:
    with pytest.raises(PolicyError, match=r"org\.toml") as info:
        parse_policy(text, path="org.toml")
    assert message in str(info.value)


def test_policy_files_saved_with_a_bom_load(tmp_path: Path) -> None:
    path = tmp_path / "policy.toml"
    path.write_bytes(b"\xef\xbb\xbf[limits]\r\npassword_min_length = 12\r\n")  # PowerShell 5.1
    assert load_policy(path).limits.password_min_length == 12
    with pytest.raises(PolicyError, match="cannot read"):
        load_policy(tmp_path / "missing.toml")


# --------------------------------------------------------------------------------------
# Applying
# --------------------------------------------------------------------------------------


def test_disabled_controls_skip_and_waivers_mark_failures() -> None:
    policy = parse_policy(POLICY)
    report = report_with(
        control("win.accounts.guest"),
        control("win.accounts.administrator", PASS),
        control("win.bitlocker.system"),
        control("win.rdp.nla"),
        control("win.uac.enabled", PASS),
    )
    outcome = apply_policy(policy, report, None, today=TODAY)
    status = {c.control_id: c.status for c in report.checks}
    assert status == {
        "win.accounts.guest": SKIP,
        "win.accounts.administrator": SKIP,
        "win.bitlocker.system": WAIVED,
        "win.rdp.nla": FAIL,  # waiver expired: the finding counts again
        "win.uac.enabled": PASS,
    }
    bitlocker = next(c for c in report.checks if c.control_id == "win.bitlocker.system")
    assert "waived until 2027-03-31: Windows Home edition" in bitlocker.evidence
    assert outcome.disabled == ["win.accounts.guest", "win.accounts.administrator"]
    assert [w["id"] for w in outcome.waived_controls] == ["win.bitlocker.system"]
    assert [w["id"] for w in outcome.expired] == ["win.rdp.nla"]
    assert outcome.unused == ["CVE-2026-0001", "mac.filevault", "ssh.X11Forwarding"]
    notes = outcome.notes()
    assert any("win.rdp.nla expired on 2026-11-30" in n for n in notes)
    assert any("matched nothing" in n and "mac.filevault" in n for n in notes)
    # Waived and skipped controls are left out of the score: 1 pass, 1 fail.
    assert compute_score(report.checks) == 50.0
    assert report.waived == 1 and report.to_dict()["waived"] == 1


def test_waived_cves_leave_the_risk_ranking_until_they_expire() -> None:
    policy = parse_policy(POLICY)
    vulns = (
        Vulnerability("CVE-2026-0001", "CRITICAL", ("CVE-2026-0001",), exploited=True),
        Vulnerability("CVE-2026-0002", "HIGH", ("CVE-2026-0002",)),
    )
    only = (Vulnerability("DSA-1", "HIGH", ("CVE-2026-0001",)),)  # matched through its CVE
    cve = CVEScanResult(
        ecosystem="Debian:12",
        findings=[
            PackageFinding("openssl", "3.0", "openssl", "3.0", vulns),
            PackageFinding("zlib", "1.3", "zlib", "1.3", only),
        ],
    )
    outcome = apply_policy(policy, HardeningReport(), cve, today=TODAY)
    assert [f.package for f in cve.findings] == ["openssl"]  # zlib's only advisory waived
    assert [v.id for v in cve.findings[0].vulnerabilities] == ["CVE-2026-0002"]
    assert {w["id"] for w in outcome.waived_advisories} == {"CVE-2026-0001", "DSA-1"}
    assert [w["id"] for w in outcome.expiring_soon] == ["CVE-2026-0001", "DSA-1"]  # 9 days
    risks = correlate(cve.findings, [], None)
    assert [r.effective_risk for r in risks.risks] == ["HIGH"]  # the exploited one is waived

    later = CVEScanResult(
        ecosystem="Debian:12",
        findings=[PackageFinding("openssl", "3.0", "openssl", "3.0", vulns)],
    )
    expired = apply_policy(policy, HardeningReport(), later, today=date(2026, 12, 11))
    assert len(later.findings[0].vulnerabilities) == 2
    assert [e["id"] for e in expired.expired] == ["CVE-2026-0001"]


def test_waiving_one_cve_keeps_the_other_cves_of_a_notice() -> None:
    # Found on WSL Ubuntu 26.04: waiving one CVE hid a USN that lists nine.
    policy = parse_policy(POLICY)  # waives CVE-2026-0001 (expires 2026-12-10)
    usn = Vulnerability("USN-9001-1", "MEDIUM", ("CVE-2026-0001", "CVE-2026-0003", "CVE-2026-0004"))
    cve = CVEScanResult(
        ecosystem="Ubuntu:24.04:LTS",
        findings=[PackageFinding("binutils", "2.45", "binutils", "2.45", (usn,))],
    )
    outcome = apply_policy(policy, HardeningReport(), cve, today=TODAY)
    (left,) = cve.findings[0].vulnerabilities
    assert left.id == "USN-9001-1" and left.cves == ("CVE-2026-0003", "CVE-2026-0004")
    assert cve.unique_cves == 2
    (entry,) = outcome.waived_advisories
    assert entry["id"] == "CVE-2026-0001" and entry["advisory"] == "USN-9001-1"
    assert "CVE-2026-0001" not in outcome.unused

    later = CVEScanResult(
        ecosystem="Ubuntu:24.04:LTS",
        findings=[PackageFinding("binutils", "2.45", "binutils", "2.45", (usn,))],
    )
    expired = apply_policy(policy, HardeningReport(), later, today=date(2026, 12, 11))
    assert later.findings[0].vulnerabilities == (usn,)  # expired: all three count again
    assert [(e["id"], e["advisory"]) for e in expired.expired] == [("CVE-2026-0001", "USN-9001-1")]


def test_policy_outcome_serialises() -> None:
    policy = parse_policy(POLICY, path="org.toml")
    data = apply_policy(policy, report_with(control("win.bitlocker.system")), None, today=TODAY)
    out = data.to_dict()
    assert out["path"] == "org.toml" and out["limits"]["password_min_length"] == 12
    assert out["waived_controls"][0]["expires"] == "2027-03-31"
    assert out["waivers"][0]["owner"] == "it-team"


# --------------------------------------------------------------------------------------
# Thresholds reach the controls and the fix scripts
# --------------------------------------------------------------------------------------


def test_windows_limits_change_expectations_and_results() -> None:
    facts = test_windows.windows_facts(
        net_accounts=test_windows.NET_ACCOUNTS.replace("14", "12").replace(
            "Lockout threshold:                                    5",
            "Lockout threshold:                                    8",
        ),
        defender=test_windows.merged("defender", signature_age=10),
    )
    default = evaluate_windows(facts, today=test_windows.TODAY)
    custom = evaluate_windows(
        facts,
        today=test_windows.TODAY,
        limits=Limits(
            password_min_length=12,
            lockout_threshold_max=10,
            signature_max_age_days=14,
            patch_max_age_days=5,
        ),
    )

    def get(report: HardeningReport, cid: str) -> CheckResult:
        return next(c for c in report.checks if c.control_id == cid)

    assert get(default, "win.password.min-length").status == FAIL
    length = get(custom, "win.password.min-length")
    assert (length.status, length.expected, length.remediation) == (
        PASS,
        ">= 12",
        "net accounts /minpwlen:12",
    )
    assert get(default, "win.lockout.threshold").status == FAIL
    assert get(custom, "win.lockout.threshold").expected == "1-10 invalid attempts"
    assert get(custom, "win.lockout.threshold").status == PASS
    assert get(default, "win.antivirus.signatures").status == FAIL
    assert get(custom, "win.antivirus.signatures").status == PASS
    recent = get(custom, "win.updates.recent")  # hotfix 11 days old, limit 5
    assert (recent.status, recent.expected) == (FAIL, "<= 5 days ago")


def test_macos_and_ssh_limits(tmp_path: Path) -> None:
    root = test_macos.hardened_root(tmp_path / "mac")
    slow = test_macos.stderr("screenLock delay is 60 seconds\n")
    runner = test_macos.FakeRunner(test_macos.responses(screenlock=slow))
    from deb_sec_audit import macos

    strict = macos.run_macos_audit(runner=runner, root=root, use_sshd_t=False, is_root=True)
    relaxed = macos.run_macos_audit(
        runner=runner,
        root=root,
        use_sshd_t=False,
        is_root=True,
        limits=Limits(screen_lock_max_delay=60),
    )
    lock = next(c for c in relaxed.checks if c.control_id == "mac.screenlock")
    assert next(c for c in strict.checks if c.control_id == "mac.screenlock").status == FAIL
    assert (lock.status, lock.expected) == (PASS, "immediately or within 60 seconds")

    config = write_tree(tmp_path / "ssh", {"sshd_config": "MaxAuthTries 6\n"}) / "sshd_config"
    default = {c.control_id: c for c in check_sshd(config)}
    custom = {c.control_id: c for c in check_sshd(config, limits=Limits(ssh_max_auth_tries=6))}
    assert default["ssh.MaxAuthTries"].status == FAIL
    assert (custom["ssh.MaxAuthTries"].status, custom["ssh.MaxAuthTries"].expected) == (
        PASS,
        "<= 6",
    )
    assert ok("x").ok  # conftest helper import stays used


def test_fix_scripts_use_policy_thresholds_and_skip_waived() -> None:
    limits = Limits(password_min_length=12, lockout_threshold_max=3, ssh_max_auth_tries=3)
    checks = [
        control("win.password.min-length", severity="MEDIUM"),
        control("win.lockout.threshold", severity="LOW"),
        control("win.accounts.guest", WAIVED),
    ]
    script = generate_powershell_script(checks, None, limits)
    assert "net accounts /minpwlen:12" in script
    assert "/lockoutthreshold:3" in script
    assert "Disable-LocalUser" not in script  # waived: never changed

    ssh = [
        CheckResult("ssh.MaxAuthTries", "ssh", "sshd MaxAuthTries", "<= 3", "6", FAIL),
    ]
    bash = generate_script(ssh, system="linux", limits=limits)
    assert "MaxAuthTries 3" in bash and "MaxAuthTries 4" not in bash


def test_waived_controls_are_suppressed_in_sarif() -> None:
    report = report_with(control("win.bitlocker.system"), control("win.rdp.nla"))
    apply_policy(parse_policy(POLICY), report, None, today=TODAY)
    doc = build_sarif(report, None, correlate([], [], None), hostname="host-01.example")
    assert_valid_sarif(doc)
    results = {r["ruleId"]: r for r in doc["runs"][0]["results"]}
    suppression = results["win.bitlocker.system"]["suppressions"][0]
    assert suppression["kind"] == "external" and suppression["status"] == "accepted"
    assert "waived until 2027-03-31" in suppression["justification"]
    assert "suppressions" not in results["win.rdp.nla"]  # expired waiver: a normal result
