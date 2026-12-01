# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/).

## [0.3.0] - 2026-12-01

### Added

- **Multi-distro Linux support.** A new `platforms` module maps `/etc/os-release` to a
  distro family, package manager, expected MAC module, update mechanism and verified
  OSV ecosystems. Covered: Debian, Ubuntu, RHEL (`baseos` + `appstream`), Rocky Linux,
  AlmaLinux, SLES (product + Basesystem + Server Applications modules), openSUSE Leap and
  Tumbleweed, Alpine, Azure Linux / CBL-Mariner, Mageia, openEuler LTS, Wolfi and
  Chainguard. Fedora, CentOS Stream, Oracle Linux, Amazon Linux and Arch get every
  hardening check, with the CVE scan skipped and an explanatory note.
- **RPM inventory.** `rpm -qa` with the source RPM name and `[epoch:]version-release`;
  all installed versions of one name, such as kernels, are kept.
- **APK inventory.** `/lib/apk/db/installed`, using the origin package.
- **Multi-ecosystem scans.** Each distro's ecosystems are queried and the results
  unioned.
- **SELinux controls:** `selinux.enabled`, `selinux.enforcing` and `selinux.config`.
  The MAC check follows the kernel's active LSM list, falling back to the family
  default, and distros without a MAC get `mac.lsm`.
- **firewalld detection** (`firewall-cmd --state`).
- **Automatic-update checks per family:** `dnf.automatic-updates` (dnf4/dnf5 timers plus
  `apply_updates`) and `zypper.automatic-updates` (YaST AOU or transactional-update).
- **`/proc/net` socket fallback** for systems without `ss` (such as minimal Alpine and
  RHEL images), with `/proc/<pid>/fd` owner lookup.
- **RHEL/SUSE service names:** `sshd`, `httpd`, `mariadb`, `mysqld` and `redis`. Unit
  aliases are merged by `Id`, and the correlator maps RPM package names to these units.
- **Remediation:** a dnf-automatic section, and the SSH reload unit (`ssh` or `sshd`) is
  detected at runtime.
- **Runs on Windows and macOS.** The CLI works in cmd, PowerShell, Windows Terminal and
  macOS/Linux terminals. On non-Linux hosts `scan` explains how to audit a Linux machine
  or WSL; `diff` and the cache commands work everywhere.
- **Safe output on Windows.** Output is UTF-8 safe for pipes, redirection and `NUL`, and
  the OSV cache goes in the per-OS user cache directory.
- **Start-up banner** with block letters and the author line
  `by Kemal Damsara <kemaldamsara2001@gmail.com>`. It shows only in interactive
  terminals, falls back to a compact header on narrow terminals, and can be turned off
  with `--no-banner` / `DEB_SEC_AUDIT_NO_BANNER=1`. `--version` and `--help` show the
  author too.
- **Real-distro test matrix:** `examples/Dockerfile.distro`, `examples/distro_matrix.py`
  and `make distro-test`, covering Debian 12, Ubuntu 24.04, Rocky 9, AlmaLinux 9,
  RHEL UBI 9, openSUSE Leap 15.6, Alpine 3.21 and Fedora 41.
- **CI:** jobs for Windows and macOS (pytest plus cmd/PowerShell smoke tests) and the
  distro matrix.

### Changed

- `scan_packages` accepts one or several ecosystems. `CVEScanResult` gains
  `ecosystems`.
- Snapshots record `distro` and `family` in their host metadata (ignored by `diff`).
- SARIF package results point at the distro's package database, and include the
  version in the identity when one name is installed in several versions.
- Package metadata and LICENSE now name Kemal Damsara as the author.

## [0.2.0] - 2026-12-01

### Added

- **Numeric risk score.** Every correlated finding now carries
  `R_eff = min(10.0, S_base × W_net × W_sand × W_kern)` next to the policy tier. It
  includes `base_score`, `effective_score`, the `multipliers`, a human-checkable
  `score_breakdown` and an extended `context_note`. The score is computed in exact
  decimal arithmetic and rounded half-up. Findings are ranked by tier, then score.
- **SARIF v2.1.0 export** (`scan --sarif-out PATH`) for GitHub Code Scanning:
  - one rule per failed control and per OSV advisory
  - `security-severity`, stable `partialFingerprints` and `file:line` locations
  - a per-host `automationDetails` category
  - validated against the official OASIS schema in CI
- **AppArmor controls.** `apparmor.enabled` checks that the LSM is on.
  `apparmor.enforce` requires at least one enforcing profile and none in complain mode;
  profiles come from `/sys/kernel/security/apparmor/profiles`, else `aa-status --json`.
- **Unattended security upgrades.** `apt.update-package-lists` and
  `apt.unattended-upgrade` are evaluated with APT's last-value-wins semantics across
  `apt.conf.d` (via `apt-config dump` when available), and the package must be
  installed.
- **Mount hardening.** `nodev`, `nosuid` and `noexec` on `/tmp` and `/dev/shm`, parsed
  from `/proc/mounts`.
- **`sshd -T` effective configuration** is used when permitted (`--sshd-t/--no-sshd-t`).
  Static parsing still provides `file:line` provenance.
- **Evidence and severity on every control.** Each `CheckResult` now has `evidence`,
  `location`, `line` and `severity`. The hardening table shows the evidence.
- **systemd details.** Sandbox levels (`strict` / `partial` / `none`) and the unit
  `FragmentPath`.
- **`--proc-root` / `--sys-root`** options for labs and forensic images.
- **Reproducible vulnerable lab.** `examples/Dockerfile.vuln-lab` (Ubuntu 22.04) has a
  weak `sshd_config` with a first-match-wins drop-in, permissive `/proc` and `/sys`
  fixtures, a hardened `baseline.json` and a self-verifying `demo.sh`.
- **`Makefile`** with `install`, `lint`, `fmt`, `test`, `lab-build`, `demo` and `clean`.
- **CI.** Python 3.14 joins the test matrix, and a Docker lab job was added.

### Changed

- `dpkg-query` now reads
  `${Package}\t${Version}\t${source:Package}\t${source:Version}\t${Status}`.
  - The status column is located by content, so v0.1 and 3-column layouts still parse.
  - `hold ok installed` packages are now included.
  - OSV is queried once per unique source package and version, falling back to the
    binary package when no source is reported.
  - Advisories are attached to every binary from a source and de-duplicated per binary.
- Advisory base scores follow the severity source: the CVSS v3 score when the label came
  from CVSS, otherwise the band midpoint. A severity-less notice inherits the score of
  its highest-rated sibling.
- The OSV cache (schema v2) stores trimmed raw OSV records and normalises them on read.
  The v0.1 `vuln_cache` table is dropped on open, and its advisory details are
  refetched by the next online scan.
- Remediation:
  - The SSH drop-in is only used when its `Include`, absolute or relative, precedes the
    managed directives; otherwise settings are prepended.
  - New APT drop-in `99zz-deb-sec-audit-auto-upgrades`.
  - `sysctl --system`, `systemctl reload` and package installation failures log a
    warning instead of aborting the script.
- GitHub Actions bumped to `checkout@v7`, `setup-python@v7` and `upload-artifact@v7`.

### Fixed

- OpenSSH precedence: a `Match` block inside an `Include`d file now only affects the rest
  of that file, as in OpenSSH. Previously it ended global parsing for every later file.
- OpenSSH trailing `# comments` on directive lines are ignored.

## [0.1.0] - 2026-12-01

### Added

- Initial release:
  - sysctl, SSH, firewall, SUID, socket and systemd hardening audit with a CIS score
  - distro-aware OSV CVE scanning with a SQLite cache and offline mode
  - context-aware risk tiers
  - deterministic drift baselines and `diff`
  - dry-run remediation script
  - typer/rich CLI, pytest suite and CI
