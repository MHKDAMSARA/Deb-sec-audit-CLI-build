# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/).

## [0.7.0] - 2026-12-06

### Added

- **Linux laptop and desktop controls**, matching what Windows and macOS already
  check (BitLocker/FileVault, Secure Boot, screen lock, automatic login):
  - `disk.encryption`: `/`, a separate `/home` or `/var`, and every swap area must be
    on dm-crypt (LUKS1/2, plain, BitLocker) or ZFS native encryption. The device stack
    is followed through LVM, RAID and multipath in `/sys/class/block`, so LVM on LUKS
    (Ubuntu's encrypted install) and btrfs on LUKS (Fedora's) pass. zram swap counts as
    encrypted; dm-verity and dm-integrity do not. HIGH on laptops, MEDIUM on desktops.
  - `boot.secureboot`: the `SecureBoot` EFI variable is on and the firmware is not in
    setup mode. Legacy BIOS boot fails.
  - `desktop.screenlock`: GNOME, Cinnamon and MATE through `gsettings` (the user's
    value, else the administrator's dconf default, else the schema's), and KDE Plasma
    through `kscreenlockerrc` (kiosk `[$i]` entries in `/etc/xdg` win). The desktop
    must lock after at most 15 minutes idle (CIS) and ask for the password within
    5 seconds. MATE's minutes are converted. Run as root without `sudo`, as the daily
    job does, every login account is read, each through `runuser` as that user.
  - `login.autologin`: automatic or timed login in GDM, LightDM (`conf.d` order) or
    SDDM (`conf.d`, then `sddm.conf`), or an `agetty --autologin` console override.
- **Machine type** (`form_factor` in the JSON report, `Machine:` in the summary):
  container, WSL, virtual machine, or the DMI chassis type (laptop, desktop, server),
  with a system battery marking laptops whose firmware names no chassis. Disk
  encryption and Secure Boot are evaluated on physical laptops and desktops only;
  everywhere else they are `SKIP` with the reason, so server, VM, container and WSL
  scores do not change.
- Policy limit `screen_idle_max_seconds` (default 900); `screen_lock_max_delay` now
  also applies to `desktop.screenlock`.
- CI builds plain, LUKS2, LVM-on-LUKS2 and dm-crypt swap volumes on loop devices of a
  real Ubuntu kernel and checks how `disk.encryption` reads each. It also compares
  `boot.secureboot` with `mokutil --sb-state`, and reads real GNOME settings both as
  the user and as root through `runuser`.

### Changed

- The fix script lists the four new controls for manual review with the exact
  setting or file to change; it changes none of them.
- The vulnerable lab's baseline includes the new controls (skipped in its container).

## [0.6.0] - 2026-12-05

### Added

- **Real-world evidence** in [`docs/evidence/`](docs/evidence/README.md): recorded
  sessions on a personal laptop, Windows 11 in PowerShell and Ubuntu 26.04 on WSL 2.
  Each step has its full output, exit code and time. The WSL session includes the daily
  job installed in systemd, run as root and removed. The CI logs of the daily job on
  the Windows, macOS and Ubuntu runners are kept there as well. The README poster now
  shows these 0.6.0 results.

- **Organisation policy file** (`scan --policy FILE`, or `DEB_SEC_AUDIT_POLICY`; TOML;
  `deb-sec-audit init-policy` writes a commented template).
  - `[limits]` changes the numeric thresholds: Windows password length, lockout
    threshold, patch age and signature age; the macOS screen-lock delay; and SSH
    `MaxAuthTries`. The remediation scripts set the policy values too.
  - `[controls] disabled` switches controls off; they are reported as `SKIP` and left
    out of the score. `*` and `?` wildcards work.
  - `[[waivers]]` accepts the risk of one failing control, or one CVE or advisory, with
    a required reason and expiry date (and an optional owner):
    - a waived control is reported as the new status `WAIVED`, left out of the score
      and the remediation script, and suppressed in SARIF (`external` / `accepted`);
    - a waived CVE leaves the risk ranking and `--fail-on-critical`;
    - expired waivers count again, waivers expiring within 14 days are flagged, and
      entries that matched nothing are listed.
  - Unknown keys, missing reasons or expiry dates, and out-of-range values are errors
    (exit 3), so a typo cannot weaken a policy. Files with a UTF-8 BOM load.
  - The JSON report gains a `policy` section.
- **HTML report** (`scan --html-out FILE`): one self-contained page with summary cards,
  "What to fix first", OS updates, failed and waived controls with their fixes,
  vulnerabilities with advisory links, the policy and the listening sockets.
  - No JavaScript and nothing loaded from the internet.
  - Works in light and dark mode and prints cleanly.
  - Untrusted text is escaped, and only `http(s)` links are rendered.
- **`deb-sec-audit monitor --state-dir DIR`**: the scheduled form of `scan`.
  - The first run saves a baseline, and later runs are diffed against it. A damaged
    baseline is an error, never replaced.
  - Each run keeps JSON, HTML, SARIF and drift reports, plus `latest.*` and one
    `history.jsonl` line, and rotates old runs (`--keep`).
  - It writes a summary to syslog (`logger`) or the Windows event log (`eventcreate`,
    event 100 / 101).
  - `--fail-on-drift` and `--fail-on-critical` exit codes. The state directory is
    created with mode 0750.
- **`deb-sec-audit schedule`**: writes a dry-run-by-default installer for a daily
  `monitor` run, as root or SYSTEM:
  - **Linux:** a systemd service and timer (a crontab line when there is no systemd);
  - **macOS:** a launchd daemon, with a bash 3.2 compatible installer;
  - **Windows:** a Task Scheduler task, with the state folder restricted to
    Administrators and SYSTEM.

  `--apply` / `-Apply` installs it and `--remove` / `-Remove` uninstalls it.
  `--offline` and `--skip-cve` pass through to the job, and `--for` targets another OS.
- **`python -m deb_sec_audit`** entry point, which the scheduled jobs use.
- **CI:**
  - On every push, the Windows, macOS and Ubuntu runners install the daily schedule for
    real, run it once as SYSTEM or root, check its report, and remove it again.
  - The policy, HTML and `monitor` commands also run live on those runners.
- **`generated_at`** timestamp in the JSON report.

### Changed

- `hardening.Limits` carries the configurable thresholds through every evaluator and
  the remediation generators; the defaults are unchanged.
- The score, the kernel pass ratio and the summary counts leave `WAIVED` controls out.

### Fixed

These five bugs were found by the real-world runs.

- **Windows support status:** in the first days of every month, every Windows version
  was reported as "no longer supported".
  - Microsoft opens each month's release in its Security Update Guide with the month's
    first CVEs, often Azure or open-source ones, days before Patch Tuesday.
  - A newer release now counts against a Windows version only once its Windows updates
    are out, which the scan checks by Windows Server being listed in it. The result is
    cached per release revision.
  - The search for the product's name now looks through 6 releases instead of 3.
- **Exploited CVEs on Linux:** the Linux (OSV) scan now flags CVEs on the CISA KEV list
  as exploited in the wild, so they are ranked CRITICAL as documented. Until now only
  the Windows and macOS scans used the list. The Linux summary shows the count.
- **CVE waivers:** a waiver for one CVE no longer hides the other CVEs of an advisory
  that lists several, such as an Ubuntu USN. Only the waived CVE is removed, and the
  waiver entry names its advisory.
- **Duplicate CVE:** the "known exploited" note names each CVE once, even when two
  advisories of one package list it.
- **HTML report layout:** long evidence and fix text now wraps instead of running past
  the edge of the table.

A live demo on the same laptop found one more:

- **Patch level shown as "not determined" on a patched machine.** On 5 December 2026
  Microsoft's API refused requests (HTTP 429). The Windows scan finished from its
  cache, but the summary only said "up to date" when there was no warning at all.
  The HTML report had the opposite fault: it showed "up to date" even when no patch
  data could be loaded. Both now use a new `os_patch.determined` field in the JSON
  report, which is true once the comparison with the vendor's releases has finished
  from live or cached data.

## [0.5.1] - 2026-12-02

### Added

- **docs/REAL_WORLD_TESTING.md**: what the tool found and fixed on real machines with
  live vendor data, covering a Windows 11 laptop, Windows Server 2025, macOS 26 (Apple
  silicon), macOS 15 (Intel), Ubuntu 26.04 on WSL, 8 distribution containers and the
  vulnerable lab. It also lists what has not been tested on real hardware yet. The
  README gains a summary table and a results poster
  (`docs/real-world-results.svg`, plus a PNG for the social preview).
- **Release automation** (`.github/workflows/release.yml`). Pushing a `vX.Y.Z` tag:
  - checks the tag matches the package version and that `CHANGELOG.md` has notes for
    it;
  - builds the sdist and wheel, passes `twine check --strict`, and smoke-tests the
    wheel in a clean virtualenv;
  - writes `SHA256SUMS` and, on public repositories, a signed build-provenance
    attestation;
  - creates the GitHub Release;
  - publishes to PyPI through Trusted Publishing once enabled
    (`PUBLISH_TO_PYPI`).

  A new CI job builds the packages the same way on every push.
- **Project files:** `SECURITY.md` (private reporting, scope, security design),
  `CONTRIBUTING.md`, issue forms that ask for redacted output, a pull request
  checklist, `docs/RELEASING.md`, and changelog, security and real-world-testing links
  in the package metadata.

### Fixed

- **Corporate networks.** HTTPS to OSV, Microsoft, SOFA, CVE records and CISA now trusts
  the operating system's certificate store as well as the bundled Mozilla roots, plus an
  optional `SSL_CERT_FILE`. Before, a company proxy that inspects TLS made every CVE
  lookup fail. Proxies (`HTTPS_PROXY`, `NO_PROXY`) were already honoured.
- **Packaging.** The license is declared as an SPDX expression (`license = "MIT"`,
  `license-files`) instead of the table form and license classifier. setuptools warned
  that builds would need updating by 2027-02-18. The build now requires setuptools 77
  or later.

## [0.5.0] - 2026-12-02

### Added

- **Windows OS CVE scan** from the Microsoft Security Update Guide.
  - The exact MSRC product is derived from the build, `DisplayVersion`/`ReleaseId`,
    client or server, Server Core and native architecture, for example
    `Windows 11 Version 24H2 for x64-based Systems`. Microsoft's own inconsistent
    spelling (`Windows 11 version 26H1 ...`) is matched case-insensitively.
  - Monthly releases are walked from the newest until one is fully installed (at most
    24 months).
  - A CVE is fixed when the installed `10.0.<build>.<UBR>` reaches the lowest regular
    security update build, or when one of its KBs is installed. Hotpatch builds count
    only when installed.
  - Findings are grouped by component from the CVE title, with Microsoft's severity,
    CVSS, the fixing KB and the MSRC link.
- **macOS OS CVE scan** from the SOFA feed: CVEs fixed in releases of the installed
  major version newer than this Mac, with Rapid Security Responses ordered correctly.
  - CVSS comes from the CVE records (vendor score first, then CISA ADP; v3.x before v4.0),
    plus each CVE's impact statement.
  - Major versions outside Apple's three newest, or missing from the feed, are reported
    as no longer supported.
- **Exploited in the wild**: the CISA KEV catalog (plus Apple's flags) marks exploited
  CVEs. New policy rule 0: any finding with one is CRITICAL whatever its exposure, so
  `--fail-on-critical` catches it.
- **Windows components matched to listening ports** in the correlator: SMB Server
  (445/139), Remote Desktop Services (3389), RPC runtime (135), HTTP.sys/IIS, WinRM, DNS,
  LDAP, Kerberos, DHCP, MSMQ, NFS, IKE, RRAS, SNMP and WSUS. Client components are never
  matched. These profiles apply only to Windows findings.
- **OS patch level** in the summary panel (`Microsoft/Apple patch level`, missing
  updates, open CVEs, exploited count) and in JSON as `cve.os_patch`. New `cve.source`
  (`osv`, `msrc`, `apple`), `cve.notes` and `cve.exploited_cves`, and per advisory
  `exploited`, `fixed_in` and `url`.
- **Remediation scripts** list the missing updates as `[os.updates]` for manual action:
  the KB and a Microsoft Update Catalog link, or the macOS releases and `softwareupdate`.
- **SARIF**: OS CVE rules link to the Microsoft or Apple advisory, say which update fixes
  them and carry an `exploited-in-the-wild` tag. Results point at the `CurrentVersion`
  registry key or `SystemVersion.plist`.
- **Windows collector**: `installation_type`, `edition`, native `arch`, `release_id` and
  the full installed KB list.
- **Cache schema v3**: a `feed_cache` table for the Microsoft, SOFA, CVE-record and KEV
  data. MSRC months are reused until Microsoft revises them, so `--offline` reproduces
  the last online scan. `cache-stats` lists the feeds.
- **Tests**: a fake advisory server (MSRC with OData paging and filters, SOFA, CVE
  records, KEV) covers the new scans. Every test gets a temporary cache, and real network
  access is blocked.
- **CI**: the Windows and macOS runners run the live OS CVE scan, then repeat it with
  `--offline` and require the same result. The patch level and CVE totals are published
  as annotations.

### Changed

- `scan` on Windows and macOS runs the OS CVE scan instead of noting that OSV has no
  data; `--offline` and `--skip-cve` now apply there too.
- The SARIF result count checked in CI includes OS advisories.
- The risk table names its column `Component` (Windows) or `Fixed by update` (macOS).
- `ServiceProfile` patterns match case-insensitively on every OS.

## [0.4.0] - 2026-12-01

### Added

- **Native Windows audit** (Windows 10/11, Windows Server 2016+), with 23 controls:
  - firewall profiles (effective `ActiveStore` policy, inbound default, `MpsSvc` state)
  - Defender real-time protection, or a third-party antivirus through Security Center
  - signature age and Tamper Protection
  - BitLocker: `Get-BitLockerVolume` when elevated, Explorer's
    `System.Volume.BitLockerProtection` otherwise
  - Secure Boot and memory integrity (HVCI)
  - Windows Update policy, service state and pauses, and patch age (≤ 45 days)
  - SMBv1 server and client, and RDP NLA with Group Policy precedence
  - UAC (three controls), LSA protection and WDigest
  - built-in Guest and Administrator accounts
  - minimum password length and lockout threshold; `net accounts` is parsed by position
    in any display language

  The facts come from one read-only PowerShell script (5.1, or 7 as a fallback), passed
  in plain text with `-Command` so process logs show exactly what ran. Its output is
  ASCII-only JSON, and every rule is evaluated in pure Python. It needs no administrator
  rights.
- **Windows listening sockets** from `Get-NetTCPConnection` / `Get-NetUDPEndpoint`, with
  process names and, for `svchost`, the services it hosts. Dynamic-range UDP endpoints
  are left out so drift diffs stay quiet.
- **Native macOS audit** (macOS 12+), with 16 controls plus OpenSSH:
  - FileVault, Gatekeeper and SIP
  - Application Firewall and stealth mode
  - four Software Update settings; configuration profiles take precedence
  - Remote Login, Screen Sharing, File Sharing and Remote Apple Events, from launchd
    overrides (both `launchctl` formats) and listening ports
  - guest user, automatic login and screen lock
  - the `ssh.*` controls whenever Remote Login is on
  - sockets from BSD `netstat`, with owners from `lsof -F`
- **`remediate.ps1` for Windows.** It is dry-run by default, and `-Apply` requires an
  elevated PowerShell on Windows. The dry-run also works in PowerShell 7 on Linux and
  macOS, for review.
  - Before any change it saves the registry keys (`reg export`), the firewall policy
    (`netsh advfirewall export`) and the security policy (`secedit /export`) to a
    `%ProgramData%` backup folder readable only by Administrators and SYSTEM.
  - It fixes the firewall, Defender, automatic updates, SMBv1, RDP NLA, UAC, LSA
    protection, WDigest, Guest, and password and lockout policy.
  - It lists BitLocker, Secure Boot, memory integrity, Tamper Protection, update
    installation, the Administrator account and third-party antivirus for manual review.
  - It reports warnings and when a restart is needed, and is written as UTF-8 with BOM
    and CRLF for Windows PowerShell 5.1.
- **macOS remediation** in the bash script (bash 3.2 compatible):
  - Application Firewall, stealth mode and Gatekeeper
  - Software Update settings (unless a profile manages them)
  - Guest user off and automatic login removed
  - SSH hardening without GNU `sed -i` or systemd
- **Shared `ControlSpec`** helper for declaring controls, and `os_name` / `os_version`
  in the hardening report.
- **CI** runs a live audit on the Windows and macOS (Apple silicon and Intel) runners and
  validates the report and SARIF. It also checks the generated script (PowerShell parser
  or `bash -n`, then a dry-run). Finally it **applies the remediation on the throwaway
  runner and re-scans**: every fix that takes effect at once must pass (unless the script left it
  for manual review), and nothing may regress. Failing tests and the live audit results
  are published as annotations, which anyone can read.

### Changed

- `scan` runs the native controls on Windows and macOS instead of printing a
  "Linux only" notice. Only other operating systems still get the notice
  (`"supported": false`).
- The summary panel on Windows and macOS shows the real OS name and build. The JSON
  `host.os`, `platform.version_id` and SARIF `distro` are filled in for every OS.
- The banner tagline is now "Linux · Windows · macOS security auditor", on its own line.
- In the controls table, control IDs no longer wrap, and the severity column reads
  `MED` instead of `MEDI`.
- `run_command` replaces undecodable bytes instead of raising, which matters for
  localized Windows tools that print in the OEM code page.
- `write_script` and `generate_script` take `system=` (`linux`, `darwin` or `windows`).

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
