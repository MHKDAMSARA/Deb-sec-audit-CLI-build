# deb-sec-audit

[![CI](https://github.com/MHKDAMSARA/Deb-sec-audit-CLI-build/actions/workflows/ci.yml/badge.svg)](https://github.com/MHKDAMSARA/Deb-sec-audit-CLI-build/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.11%20%7C%203.12%20%7C%203.13%20%7C%203.14-blue)
![Linux](https://img.shields.io/badge/audits-Debian%20%7C%20Ubuntu%20%7C%20RHEL%20%7C%20Rocky%20%7C%20Alma%20%7C%20SUSE%20%7C%20Alpine-orange)
![CLI](https://img.shields.io/badge/CLI-Linux%20%7C%20Windows%20%7C%20macOS-lightgrey)
![SARIF](https://img.shields.io/badge/SARIF-v2.1.0-informational)
![Deterministic](https://img.shields.io/badge/AI%2FLLM-none%20%E2%80%94%20100%25%20rule--based-success)
![License](https://img.shields.io/badge/license-MIT-green)

**Deterministic Linux security auditing, distro-aware CVE scanning, host risk
correlation and configuration drift detection, all in one small CLI.**

Made by **Kemal Damsara** &lt;kemaldamsara2001@gmail.com&gt;.

`deb-sec-audit` checks a Linux host against CIS-derived controls:

- kernel `sysctl` settings
- the OpenSSH daemon, including `Include` drop-ins and `sshd -T`
- the firewall (ufw, firewalld or nftables) and SUID/SGID binaries
- mandatory access control (AppArmor or SELinux)
- automatic security updates (APT, dnf-automatic or SUSE)
- `/tmp` and `/dev/shm` mount options
- `systemd` sandboxing

It also finds the OSV advisories that affect your installed packages, resolved through
each distribution's **source** packages, and scores each one by how reachable and
confined it really is: `R_eff = min(10, S_base × W_net × W_sand × W_kern)`. Results go
to the terminal, JSON, drift baselines, a dry-run remediation script, or **SARIF v2.1.0**
for GitHub Code Scanning.

There is no AI and no heuristics: the same input always produces the same output.

---

## Supported platforms

| Distribution | Packages read from | OSV ecosystem(s) queried | MAC audited | Automatic updates audited |
|---|---|---|---|---|
| Debian 11 / 12 / 13 | dpkg → source package | `Debian:12` | AppArmor | unattended-upgrades (APT) |
| Ubuntu 22.04 / 24.04 / 26.04 LTS (and interim releases) | dpkg → source package | `Ubuntu:24.04:LTS` | AppArmor | unattended-upgrades (APT) |
| RHEL 8 / 9 / 10 | rpm → source RPM | `Red Hat:enterprise_linux:9::baseos` + `::appstream` | SELinux | dnf-automatic |
| Rocky Linux, AlmaLinux 8 / 9 | rpm → source RPM | `Rocky Linux:9`, `AlmaLinux:9` | SELinux | dnf-automatic |
| SLES 15 SPx | rpm → source RPM | `SUSE:Linux Enterprise Server 15 SP6` + Basesystem + Server Applications modules | whichever LSM is active | YaST online update or transactional-update |
| openSUSE Leap / Tumbleweed | rpm → source RPM | `openSUSE:Leap 15.6`, `openSUSE:Tumbleweed` | whichever LSM is active | YaST online update or transactional-update |
| Alpine 3.x | apk → origin package | `Alpine:v3.21` | any active LSM | not evaluated |
| Azure Linux 2 / 3, Mageia, openEuler LTS, Wolfi, Chainguard | rpm / apk | `Azure Linux:3`, `Mageia:9`, `openEuler:22.03-LTS-SP4`, `Wolfi`, `Chainguard` | per active LSM | dnf-automatic (Mageia, openEuler) |
| Fedora, CentOS Stream, Oracle Linux, Amazon Linux | rpm | none: OSV publishes no data, so the CVE scan is skipped | SELinux | dnf-automatic |
| Arch, Gentoo and other Linux | – | none | any active LSM | not evaluated |

Every ecosystem string was verified against the live OSV API. An unknown spelling makes
OSV reject the whole query batch, so only verified names are ever sent. Every hardening
check runs on every Linux distribution; only CVE scanning depends on OSV coverage.

CI scans real containers of Debian 12, Ubuntu 24.04, Rocky 9, AlmaLinux 9, RHEL UBI 9,
openSUSE Leap 15.6, Alpine 3.21 and Fedora 41 on every push (`make distro-test`).

### Windows and macOS

The CLI installs and runs in cmd, PowerShell, Windows Terminal and macOS/Linux
terminals. The host checks read Linux kernel and distribution state, so on Windows and
macOS `deb-sec-audit scan` explains how to audit a Linux machine instead. It exits 0,
and `--json` reports `"supported": false`.

- **Linux server:** run `deb-sec-audit scan` on the server itself.
- **WSL on Windows:** install the tool inside WSL, then run `wsl deb-sec-audit scan`.
- **Anywhere:** compare snapshots collected from your servers with
  `deb-sec-audit diff baseline.json current.json`.

`diff`, `cache-stats`, `clear-cache`, `--help` and `--version` work on every OS. The OSV
cache lives in the per-OS user cache directory: `~/.cache` on Linux,
`~/Library/Caches` on macOS and `%LOCALAPPDATA%` on Windows.

## Why this exists

| Gap | What typical tools do | What `deb-sec-audit` does |
|-----|-----------------------|---------------------------|
| **Severity without context** | A HIGH CVE in a loopback-only, sandboxed daemon gets the same rating as one bound to `0.0.0.0` with no confinement. | It correlates CVEs with sockets, `systemd` sandboxing and kernel posture to produce a policy **tier** and a numeric **R_eff** score, with the full arithmetic in every finding. |
| **Upstream vs distro versions** | Generic scanners compare upstream versions and flag backported fixes as vulnerable. | It queries OSV with the exact ecosystem and the **source** package and version, including RPM epochs. Every binary built from that source gets the advisories, de-duplicated per package. |
| **Config precedence surprises** | Tools grep `sshd_config` and miss the cloud-init drop-in that re-enables password logins. | It follows OpenSSH **first-match-wins** across `Include`d files (or uses `sshd -T` when run as root) and reports the `file:line` that set each value. |
| **One distro only** | Debian-only or RHEL-only scripts. | One CLI picks the package manager, MAC module, firewall and update mechanism from `/etc/os-release`. |
| **Point-in-time audits** | You run a report once, and then nobody notices when settings change. | It saves deterministic JSON baselines, and `diff` exits non-zero on drift (CI and cron friendly). |
| **No CI integration** | Results stay in a terminal. | `--sarif-out` writes schema-valid SARIF v2.1.0 that GitHub Code Scanning can ingest. |
| **Unsafe auto-fix** | Tools edit `/etc` in place during a scan. | A scan never changes the system. It writes a **dry-run-by-default** `remediate.sh` that backs files up first and validates `sshd -t` before reloading. |
| **Fragile in containers** | Tools crash when `systemctl`, `ss`, `sshd` or `/sys` is missing. | Every probe degrades to `SKIP` (or falls back, as `/proc/net` does for a missing `ss`); the score only counts controls that were evaluated. |

## Architecture

```
                        ┌───────────────────────────────────────────┐
                        │   cli.py (typer) · banner.py · platforms  │
                        │  scan · diff · cache-stats · clear-cache  │
                        └──────┬─────────────────────────┬──────────┘
          os-release → family, │                         │ package manager,
          MAC, update mechanism│                         │ OSV ecosystems
        ┌──────────────────────▼──────────┐   ┌──────────▼───────────────────────┐
        │          hardening.py           │   │          cve_scanner.py          │
        │ /proc/sys sysctl (7)            │   │ dpkg / rpm / apk inventory       │
        │ sshd: Include, first-match,     │   │   → source pkg + version (epoch) │
        │       sshd -T, file:line        │   │ multi-ecosystem OSV querybatch   │
        │ ufw / firewalld / nft · SUID    │   │ LocalOSVCache (SQLite, 24h TTL)  │
        │ AppArmor or SELinux (by LSM)    │   │ severity: distro > CVSS v3 > db  │
        │ APT / dnf-automatic / SUSE AOU  │   │ base score: CVSS or band midpoint│
        │ /proc/mounts · ss or /proc/net  │   └──────────┬───────────────────────┘
        │ systemctl show (aliases merged) │              │ vulnerable packages
        └──────────────┬──────────────────┘              │
                       │ sockets, sandbox level,         │
                       │ kernel pass ratio               │
                       └──────────────┬──────────────────┘
                                      ▼
                    ┌───────────────────────────────────────┐
                    │            correlator.py              │
                    │ policy tier + R_eff = min(10, S_base  │
                    │   × W_net × W_sand × W_kern)          │
                    └──────────────────┬────────────────────┘
          ┌──────────────┬─────────────┼──────────────┬──────────────────┐
          ▼              ▼             ▼              ▼                  ▼
    ┌───────────┐ ┌─────────────┐ ┌──────────┐ ┌──────────────┐ ┌─────────────────┐
    │ drift.py  │ │remediate.py │ │ sarif.py │ │ rich tables  │ │ --json report   │
    │ baselines │ │ dry-run bash│ │ SARIF    │ │ evidence,    │ │ --fail-on-      │
    │ diff → 1  │ │ + backups   │ │ v2.1.0   │ │ R_eff        │ │   critical      │
    └───────────┘ └─────────────┘ └──────────┘ └──────────────┘ └─────────────────┘
```

## Installation

Requires Python 3.11+ on Linux, Windows or macOS.

```bash
git clone https://github.com/MHKDAMSARA/Deb-sec-audit-CLI-build.git
cd Deb-sec-audit-CLI-build
python3 -m venv .venv && . .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -e ".[dev]"        # or: pip install .   /   make install
deb-sec-audit --version
```

Or install it as an isolated tool:

```bash
pipx install git+https://github.com/MHKDAMSARA/Deb-sec-audit-CLI-build.git
```

The runtime dependencies are `typer`, `rich` and `httpx`, plus the standard library.
There are no AI or LLM libraries.

> **Tip:** Run as root (`sudo -E .venv/bin/deb-sec-audit scan`) for complete results.
> Without root, `sshd -T`, AppArmor profile lists, firewall status and socket owner
> names may be unreadable. Those checks fall back (for example, static `sshd_config`
> parsing) or report `SKIP`, never a false failure.

## Usage

### Full audit

```bash
deb-sec-audit scan                               # hardening + CVE + correlation
deb-sec-audit scan --skip-cve                    # hardening only (no network)
deb-sec-audit scan --offline                     # CVEs from local cache only, zero network calls
deb-sec-audit scan --json > report.json          # machine-readable report on stdout
deb-sec-audit scan --sarif-out results.sarif     # SARIF v2.1.0 for GitHub Code Scanning
deb-sec-audit scan --fail-on-critical            # exit 2 if any CRITICAL effective risk
deb-sec-audit scan --no-sshd-t                   # static sshd_config parsing only
deb-sec-audit scan --save-baseline baseline.json --remediate-out remediate.sh
```

Advanced options for labs, forensics and tests: `--proc-root PATH` (alternate `/proc`
for sysctl and mount checks) and `--sys-root PATH` (alternate `/sys` for AppArmor and
SELinux).

### Start-up banner

In an interactive terminal, the CLI opens with a block-letter banner and the author
line `by Kemal Damsara <kemaldamsara2001@gmail.com>`. On narrow terminals a compact
header is shown instead. The banner is never written into `--json` output, SARIF files,
pipes or redirected output. Turn it off with `deb-sec-audit --no-banner …` or
`DEB_SEC_AUDIT_NO_BANNER=1`.

### Drift detection

```bash
deb-sec-audit scan --save-baseline /var/lib/deb-sec-audit/baseline.json
# ... later ...
deb-sec-audit scan --save-baseline /tmp/current.json
deb-sec-audit diff /var/lib/deb-sec-audit/baseline.json /tmp/current.json
echo $?   # 0 = clean, 1 = drift detected, 3 = invalid input
```

`diff` reports:

- changed kernel, SSH, MAC, update, mount and systemd controls (`regressed`,
  `improved` or `changed`)
- newly opened and closed listening ports
- newly introduced and patched package advisories

It ignores timestamps, hostnames and the distro metadata. A control that is `SKIP` in
either snapshot is not counted as drift.

### GitHub Code Scanning (SARIF)

```yaml
# .github/workflows/host-audit.yml -- run on the host you want to audit
jobs:
  audit:
    runs-on: self-hosted
    permissions:
      contents: read
      security-events: write
    steps:
      - run: pipx install git+https://github.com/MHKDAMSARA/Deb-sec-audit-CLI-build.git
      - run: deb-sec-audit scan --sarif-out deb-sec-audit.sarif
      - uses: github/codeql-action/upload-sarif@v4
        with:
          sarif_file: deb-sec-audit.sarif
```

Code scanning must be available for the repository: it is free for public repositories
and needs GitHub Code Security on private ones. Each host gets its own
`automationDetails` category (`deb-sec-audit/<hostname>/`), so several hosts can upload
to one repository. Package results point at the package database: `var/lib/dpkg/status`,
`var/lib/rpm/rpmdb.sqlite` or `lib/apk/db/installed`.

### Cache management

```bash
deb-sec-audit cache-stats            # entries, fresh/stale counts, schema, size, ecosystems
deb-sec-audit clear-cache
DEB_SEC_AUDIT_CACHE_DB=/srv/osv.db deb-sec-audit scan --offline   # or --cache-db PATH
```

Online scans refresh entries older than 24 hours. `--offline` accepts stale entries and
reports any source package that was never cached.

The cache stores trimmed raw OSV records and normalises them on read, so future scoring
changes never need a refetch.

### Remediation

```bash
deb-sec-audit scan --skip-cve --remediate-out remediate.sh
./remediate.sh               # DRY-RUN: prints every action, changes nothing
sudo ./remediate.sh --apply  # backs up to /var/backups/deb-sec-audit-<timestamp>/ first
```

The script is written with mode `0750` and does the following:

- writes sysctl fixes to `/etc/sysctl.d/99-deb-sec-audit.conf` and runs `sysctl --system`
- writes SSH fixes to `/etc/ssh/sshd_config.d/00-deb-sec-audit.conf`, but only when its
  `Include` comes before the directives being fixed; otherwise it prepends them to
  `sshd_config`
- runs `sshd -t`, and **restores the backup automatically** if validation fails
- reloads `ssh.service` (Debian/Ubuntu) or `sshd.service` (RHEL/SUSE), whichever exists
- Debian/Ubuntu: installs `unattended-upgrades` and writes the late-sorting APT drop-in
  `99zz-deb-sec-audit-auto-upgrades` (APT keeps the last value it reads)
- RHEL family: installs `dnf-automatic` (or `dnf5-plugin-automatic`), sets
  `apply_updates = yes` and `upgrade_type = security`, and enables the timer
- leaves AppArmor, SELinux, mount, firewall, SUID, systemd and SUSE update findings as
  commented manual-review guidance
- logs a warning and continues when a step cannot run (for example, no systemd in a
  container)

## Checks performed

| Area | Controls |
|------|----------|
| Kernel (`/proc/sys`) | `kernel.randomize_va_space=2`, `kernel.yama.ptrace_scope>=1`, `net.ipv4.ip_forward=0`, `net.ipv4.conf.all.accept_redirects=0`, `net.ipv4.tcp_syncookies=1`, `net.ipv4.conf.all.rp_filter=1`, `fs.suid_dumpable=0` |
| SSH | `PermitRootLogin no`, `PasswordAuthentication no`, `X11Forwarding no`, `PermitEmptyPasswords no`, `MaxAuthTries <= 4`, `ClientAliveInterval > 0`. See [SSH precedence](#ssh-precedence) for how values are resolved. |
| Firewall | `ufw status` is active, `firewall-cmd --state` reports `running`, or `nft list ruleset` has an `input`/`prerouting` hook |
| Privilege surface | SUID/SGID regular files in `/usr/bin`, `/usr/sbin`, `/bin`, `/sbin` that are not on the stock Debian/RHEL/SUSE/Alpine allowlist |
| Mandatory access control | The kernel's active LSM list (`/sys/kernel/security/lsm`) decides which module is audited; the distro default is used when that list is unreadable or names neither. **AppArmor:** `apparmor.enabled` and `apparmor.enforce` (at least one profile enforcing, none in complain mode). **SELinux:** `selinux.enabled`, `selinux.enforcing` (`/sys/fs/selinux/enforce` = 1) and `selinux.config` (`SELINUX=enforcing`). Distros with no default MAC get `mac.lsm`. |
| Automatic updates | **Debian/Ubuntu:** `APT::Periodic::Update-Package-Lists "1"` and `APT::Periodic::Unattended-Upgrade "1"`, evaluated with APT's **last-value-wins** rule (via `apt-config dump` when available), and `unattended-upgrades` must be installed. **RHEL family:** `dnf-automatic-install.timer` enabled, or a `dnf(5)-automatic` timer enabled with `apply_updates = yes`. **SUSE:** YaST automatic online update or `transactional-update.timer`. |
| Mounts (`/proc/mounts`) | `/tmp` and `/dev/shm` are separate mounts with `nodev`, `nosuid` and `noexec` |
| Network | `ss -tulnp`, or `/proc/net/{tcp,tcp6,udp,udp6}` with `/proc/<pid>/fd` owner lookup when `ss` is missing: protocol, bind address and port, owning process and PID, and public vs loopback exposure |
| systemd | `NoNewPrivileges`, `ProtectSystem`, `ProtectHome`, `PrivateTmp` for active `ssh`/`sshd`, `nginx`, `apache2`/`httpd`, `postgresql`, `mysql`/`mysqld`/`mariadb`, `docker` and `redis-server`/`redis` units. Aliases are merged by unit `Id`, and each unit is classed `strict`, `partial` or `none`. |

Every control carries a severity (LOW to CRITICAL) and an `evidence` string saying where
its value came from: a `file:line`, a command, or a compiled-in default.

**Score** = passed ÷ (passed + failed) × 100. Skipped controls are excluded.

### SSH precedence

SSH values are resolved the way OpenSSH itself resolves them:

- The **first** value of each keyword wins, across `Include`d files. Globs are expanded
  in lexical order, and relative paths resolve against `/etc/ssh`.
- A `Match` block makes only the rest of *its own file* conditional, as in OpenSSH.
- When `sshd -T` is permitted (it needs root), its effective configuration takes
  precedence, and the static parse still supplies the `file:line`.

## Package resolution

Distributions publish OSV advisories against **source** packages, so every installed
binary package is mapped back to its source before querying:

| Manager | Command / file | Source name | Version sent to OSV |
|---|---|---|---|
| dpkg | `dpkg-query -W -f='${Package}\t${Version}\t${source:Package}\t${source:Version}\t${Status}\n'` | `${source:Package}` | `${source:Version}` (binNMU-safe: `1.2-3+b1` → `1.2-3`) |
| rpm | `rpm -qa --qf '%{NAME}\t%{EPOCHNUM}\t%{VERSION}\t%{RELEASE}\t%{ARCH}\t%{SOURCERPM}\n'` | name parsed from `SOURCERPM` | `[epoch:]version-release` (the epoch matters: `1:3.0.7-24.el9`) |
| apk | `/lib/apk/db/installed` | `o:` origin | `V:` version |

For dpkg, rows with `install ok installed` or `hold ok installed` are kept; held
packages are the ones most likely to miss security updates.

- **One query per source.** OSV is queried once per unique source name and version, in
  every ecosystem of the distribution, and the results are unioned.
- **Binary fallback.** The binary name and version are used only when no source is
  known.
- **Multiple installed versions.** Several installed versions of one name, such as RPM
  kernels, are all kept and labelled `name@version` in snapshots and SARIF.
- **De-duplication.** Advisories are de-duplicated per binary package.
- **Severity inheritance.** A severity-less notice (`USN-*`, `DSA-*`) inherits the
  rating of the sibling advisory that shares its CVE.

## Risk model

Each vulnerable package gets two deterministic ratings.

### 1. Policy tier (`effective_risk`)

This tier is used for gating (`--fail-on-critical`):

| Exposure | Sandboxed (`NoNewPrivileges=yes` + `ProtectSystem=strict\|full`) | Tier |
|----------|-------------------------------|------|
| Non-loopback (`0.0.0.0`, `::`, LAN IP) | no / unknown | **CRITICAL** |
| Non-loopback | yes | advisory severity **+1 tier** |
| Loopback only (`127.0.0.0/8`, `::1`) | yes | **LOW** |
| Loopback only | no / unknown | advisory severity |
| No attributed socket | n/a | advisory severity |

### 2. Numeric score (`effective_score`)

This score is used for ranking:

```
R_eff = min(10.0, S_base × W_net × W_sand × W_kern)
```

| Factor | Value |
|--------|-------|
| `S_base` | The package's highest advisory base score. This is the CVSS v3 base score when the severity came from CVSS, otherwise the band midpoint of the distro or database rating (LOW 2.0, MEDIUM 5.5, HIGH 8.0, CRITICAL 9.5). Unrated advisories count as 5.5, but only when nothing in the package is rated. |
| `W_net` | `1.30` non-loopback listener · `1.00` local CLI/IPC (no listener) · `0.50` loopback-only listener |
| `W_sand` | `0.70` strict systemd sandbox · `1.00` partial sandbox or no daemon · `1.25` unsandboxed or unknown active daemon |
| `W_kern` | Linear from `0.85` (100% of kernel CIS controls pass) to `1.15` (0%), rounded to 3 decimals; `1.00` if no kernel control could be read |

The product is computed in exact decimal arithmetic, capped at 10.0 and rounded half-up
to one decimal. Every finding includes `base_score`, `effective_score`, the
`multipliers`, a `score_breakdown` such as `5.5 x 1.30 x 1.25 x 0.979 = 8.750 -> 8.7`,
and a `context_note`.

The tier and the score are deliberately separate. The tier is a hard policy gate: an
internet-facing, unsandboxed vulnerable daemon is always CRITICAL. The score orders
findings within and across tiers.

## Sample output

```text
 ██████╗ ███████╗██████╗     ███████╗███████╗ ██████╗
 ██╔══██╗██╔════╝██╔══██╗    ██╔════╝██╔════╝██╔════╝
 ██║  ██║█████╗  ██████╔╝    ███████╗█████╗  ██║
 ██║  ██║██╔══╝  ██╔══██╗    ╚════██║██╔══╝  ██║
 ██████╔╝███████╗██████╔╝    ███████║███████╗╚██████╗
 ╚═════╝ ╚══════╝╚═════╝     ╚══════╝╚══════╝ ╚═════╝
      A U D I T   v0.3.0  ·  Linux host security auditor
      by Kemal Damsara <kemaldamsara2001@gmail.com>

╭───────────────────────────────── deb-sec-audit 0.3.0 ─────────────────────────────────╮
│ Host: web-01.example    OS: Rocky Linux 9.5 (Blue Onyx)    Family: rhel (rpm)          │
│ OSV ecosystem: Rocky Linux:9                                                           │
│ CIS hardening score: 61.5%  (16 pass / 10 fail / 2 skipped)  Kernel CIS: 57%            │
│ (W_kern 0.979)                                                                         │
│ Packages: 512 (512 source-resolved, 0 binary fallback)  Vulnerable: 23  Advisories: 61 │
│ (C:0 H:7 M:41 L:13 ?:0)  Unique CVEs: 88  Cache: 0 hit / 214 miss                       │
╰────────────────────────────────────────────────────────────────────────────────────────╯
                                   Hardening controls
┏━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━┳━━━━━━━━━━━━━┳━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ Status ┃ Control                    ┃ Sev  ┃ Expected    ┃ Actual       ┃ Evidence               ┃
┡━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━╇━━━━━━━━━━━━━╇━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━┩
│ FAIL   │ dnf.automatic-updates      │ HIGH │ timer       │ no dnf-auto… │ systemctl is-enabled … │
│ FAIL   │ selinux.enforcing          │ HIGH │ 1           │ 0            │ /sys/fs/selinux/enfor… │
│        │                            │      │             │ (permissive) │                        │
│ FAIL   │ ssh.PasswordAuthentication │ HIGH │ no          │ yes          │ sshd -T (effective);   │
│        │                            │      │             │              │ set at /etc/ssh/sshd_… │
│ PASS   │ firewall.active            │ HIGH │ active      │ firewalld:   │ firewalld: running     │
│        │                            │      │             │ running      │                        │
│ ...    │                            │      │             │              │                        │
└────────┴────────────────────────────┴──────┴─────────────┴──────────────┴────────────────────────┘
                              Correlated host risk (top 25)
┏━━━━━━━━━━┳━━━━━━━┳━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━┳━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━┓
┃ Risk     ┃ R_eff ┃ Base ┃ Package              ┃ Exposure ┃ Sandbox ┃ Context               ┃
┡━━━━━━━━━━╇━━━━━━━╇━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━╇━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━┩
│ CRITICAL │ 8.7   │ 5.5  │ openssh-server 8.7p… │ public   │ none    │ ... R_eff 8.7 = 5.5   │
│          │       │      │                      │          │         │ x 1.30 x 1.25 x 0.979 │
│ HIGH     │ 7.8   │ 8.0  │ openssl-libs 1:3.0.… │ none     │ n/a     │ No listening socket   │
│ HIGH     │ 4.9   │ 5.5  │ nginx-core 1:1.20.1… │ public   │ strict  │ Escalated one tier... │
│ LOW      │ 2.7   │ 8.0  │ redis 7.2.4-1.el9    │ loopback │ strict  │ Downgraded to LOW...  │
└──────────┴───────┴──────┴──────────────────────┴──────────┴─────────┴───────────────────────┘
Effective risk: CRITICAL=1  HIGH=8  MEDIUM=11  LOW=3   max R_eff: 8.7
```

## Testing on real distributions

```bash
make distro-test                  # every distro below (needs Docker)
make distro-test DISTRO=rocky-9   # just one
```

`examples/distro_matrix.py` installs the tool into the official images of Debian 12,
Ubuntu 24.04, Rocky 9, AlmaLinux 9, RHEL UBI 9, openSUSE Leap 15.6, Alpine 3.21 and
Fedora 41, using `examples/Dockerfile.distro` and a uv-managed Python. It runs an online
`scan --json` inside each container and checks the detected family, package manager
and OSV ecosystem, and that the CVE scan ran cleanly (or was skipped, for Fedora).

## Vulnerable test lab

The `examples/` directory also has a reproducible, **intentionally insecure** Ubuntu
22.04 lab:

- a weak `sshd_config`, whose cloud-init-style drop-in re-enables passwords through
  first-match-wins
- disabled unattended upgrades
- permissive `/proc/sys`, `/proc/mounts` and `/sys` fixtures (a container cannot change
  the host kernel)
- a hardened `baseline.json` to diff against

```bash
make demo        # docker build + run; writes lab-out/{current.json,drift.json,report.sarif,remediate.sh}
```

The demo starts the weak `sshd` and scans with `--proc-root`/`--sys-root` pointed at the
fixtures. It diffs the scan against the baseline (regressed controls, plus sshd
rebinding from `192.0.2.10:22` to `0.0.0.0:22`), prints the dry-run remediation, and
then verifies the expected findings, exiting non-zero if they are missing. The lab never
publishes ports.

| Make target | Action |
|-------------|--------|
| `make install` | `pip install -e ".[dev]"` |
| `make lint` | `ruff check .` and `ruff format --check .` |
| `make test` | `pytest -v` |
| `make demo` | build and run the vulnerable lab (needs Docker) |
| `make distro-test` | scan real distro containers (needs Docker) |
| `make clean` | remove build, cache and lab artefacts |

## Exit codes

| Command | Code | Meaning |
|---------|------|---------|
| `scan` | 0 | completed (on Windows/macOS: platform notice shown) |
| `scan --fail-on-critical` | 2 | at least one CRITICAL effective risk |
| `diff` | 0 / 1 / 3 | clean / drift detected / unreadable or invalid snapshot |

## Development

```bash
make install
make lint
make test
```

The tests use only synthetic fixtures:

- fake `/proc`, `/sys`, `/etc`, `sshd_config` and `apt.conf.d` trees, and
  `os-release` files for every supported distro
- `ss`, `/proc/net`, `systemctl`, `sshd -T`, `apt-config`, `rpm` and `firewall-cmd`
  output
- mocked OSV HTTP transports and temporary SQLite caches
- the lab fixtures themselves

They run on Linux, macOS and Windows; POSIX-only tests are skipped elsewhere. CI also:

- runs the suite on Windows and macOS and smoke-tests the CLI in cmd and PowerShell
- validates the SARIF output against the official OASIS SARIF 2.1.0 schema
- scans the real distro containers
- runs the Docker lab

## Limitations

- **No CVE scan where OSV has no data:** Fedora, CentOS Stream, Oracle Linux, Amazon
  Linux and Arch, and derivatives such as Linux Mint or Pop!_OS, still get every
  hardening check.
- **RHEL:** only `baseos` and `appstream` are queried.
- **SLES:** the Server product plus the Basesystem and Server Applications modules are
  queried; packages from other SUSE modules may be missed.
- **Containers:** kernel-level checks (sysctl, mounts, MAC) report the host kernel's or
  runtime's state, not the image's.
- **Service attribution:** package-to-service attribution uses a fixed mapping for the
  monitored units, plus process-name matching. Vulnerable shared libraries (for example
  `libssl3`) are rated as local/IPC, not by every daemon that links them.
- **APT fallback:** APT configuration is parsed statically when `apt-config` is
  unavailable, and `#include` and `#clear` directives are not evaluated in that case.

## License

MIT © Kemal Damsara
