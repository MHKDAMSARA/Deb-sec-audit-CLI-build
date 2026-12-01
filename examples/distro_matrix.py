"""Scan real Linux distributions in Docker and verify detection and CVE mapping.

For each distribution this builds ``examples/Dockerfile.distro`` on the official
base image, runs ``deb-sec-audit scan --json --no-sshd-t`` inside it (an online
OSV scan of the image's real package inventory) and checks the detected family,
package manager and OSV ecosystem, and that the CVE scan ran without errors (or
was skipped, for distributions without OSV data).

Usage:  python examples/distro_matrix.py [--only NAME ...]    (requires Docker)
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent


@dataclass(frozen=True)
class Distro:
    name: str
    image: str
    family: str
    manager: str
    ecosystem: str | None  # None: OSV has no data, CVE scan must be skipped


DISTROS: tuple[Distro, ...] = (
    Distro("debian-12", "debian:12", "debian", "dpkg", "Debian:12"),
    Distro("ubuntu-24.04", "ubuntu:24.04", "debian", "dpkg", "Ubuntu:24.04:LTS"),
    Distro("rocky-9", "rockylinux/rockylinux:9", "rhel", "rpm", "Rocky Linux:9"),
    Distro("alma-9", "almalinux:9", "rhel", "rpm", "AlmaLinux:9"),
    Distro(
        "rhel-ubi-9",
        "registry.access.redhat.com/ubi9/ubi",
        "rhel",
        "rpm",
        "Red Hat:enterprise_linux:9::baseos",
    ),
    Distro("opensuse-leap-15.6", "opensuse/leap:15.6", "suse", "rpm", "openSUSE:Leap 15.6"),
    Distro("alpine-3.21", "alpine:3.21", "alpine", "apk", "Alpine:v3.21"),
    Distro("fedora-41", "fedora:41", "rhel", "rpm", None),
)


def _run(cmd: list[str], timeout: int) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd, cwd=REPO, capture_output=True, text=True, encoding="utf-8", timeout=timeout
    )


def check(distro: Distro) -> tuple[bool, str]:
    tag = f"deb-sec-audit-distro:{distro.name}"
    build = _run(
        ["docker", "build", "-q", "-f", "examples/Dockerfile.distro",
         "--build-arg", f"BASE={distro.image}", "-t", tag, "."],
        timeout=1800,
    )  # fmt: skip
    if build.returncode != 0:
        return False, "docker build failed: " + build.stderr.strip()[-400:]
    scan = _run(["docker", "run", "--rm", tag, "scan", "--json", "--no-sshd-t"], timeout=1800)
    if scan.returncode != 0:
        return False, f"scan exited {scan.returncode}: " + scan.stderr.strip()[-400:]
    report = json.loads(scan.stdout)
    platform, cve = report["host"]["platform"], report["cve"]

    problems: list[str] = []
    for key, expected in (("family", distro.family), ("package_manager", distro.manager)):
        if platform[key] != expected:
            problems.append(f"{key}={platform[key]!r}, expected {expected!r}")
    detected = platform["ecosystems"][0] if platform["ecosystems"] else None
    if detected != distro.ecosystem:
        problems.append(f"ecosystem={detected!r}, expected {distro.ecosystem!r}")
    if distro.ecosystem is None:
        if cve is not None:
            problems.append("CVE scan should be skipped (no OSV data)")
        summary = "CVE scan skipped: no OSV data"
    elif cve is None:
        problems.append("CVE scan did not run: " + "; ".join(report["notes"]))
        summary = "no CVE scan"
    else:
        if cve["packages_scanned"] < 5:
            problems.append(f"only {cve['packages_scanned']} packages inventoried")
        if cve["errors"]:
            problems.append("OSV errors: " + "; ".join(cve["errors"]))
        summary = (
            f"{cve['packages_scanned']} pkgs ({cve['resolution_counts'].get('source', 0)} "
            f"source-resolved), {cve['vulnerable_packages']} vulnerable, "
            f"{cve['vulnerability_count']} advisories, {cve['unique_cves']} CVEs"
        )
    checks = report["hardening"]["checks"]
    summary += f"; {len(checks)} controls, score {report['hardening']['score']}"
    return not problems, summary + ("" if not problems else " | " + " | ".join(problems))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--only", nargs="*", default=[], help="distribution names to run")
    args = parser.parse_args(argv)
    selected = [d for d in DISTROS if not args.only or d.name in args.only]
    unknown = set(args.only) - {d.name for d in DISTROS}
    if unknown:
        parser.error(f"unknown distribution(s): {', '.join(sorted(unknown))}")
    failures = 0
    for distro in selected:
        ok, summary = check(distro)
        failures += not ok
        print(f"{'PASS' if ok else 'FAIL'}  {distro.name:20} {summary}", flush=True)
    print(f"{len(selected) - failures}/{len(selected)} distributions passed")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
