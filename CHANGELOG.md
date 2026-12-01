# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/).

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
