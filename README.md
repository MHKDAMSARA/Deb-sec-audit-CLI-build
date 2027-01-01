# deb-sec-audit

[![CI](https://github.com/MHKDAMSARA/Deb-sec-audit-CLI-build/actions/workflows/ci.yml/badge.svg)](https://github.com/MHKDAMSARA/Deb-sec-audit-CLI-build/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.11%20%7C%203.12%20%7C%203.13%20%7C%203.14-blue)
![Linux](https://img.shields.io/badge/audits-Debian%20%7C%20Ubuntu%20%7C%20RHEL%20%7C%20Rocky%20%7C%20Alma%20%7C%20SUSE%20%7C%20Alpine-orange)
![Native](https://img.shields.io/badge/native%20checks-Linux%20%7C%20Windows%20%7C%20macOS-blue)
![SARIF](https://img.shields.io/badge/SARIF-v2.1.0-informational)
![Deterministic](https://img.shields.io/badge/AI%2FLLM-none%20%E2%80%94%20100%25%20rule--based-success)
![License](https://img.shields.io/badge/license-MIT-green)

**Deterministic security auditing for Linux, Windows and macOS: CIS-style hardening
checks, CVE scanning (Linux packages and the Windows and macOS operating systems), host
risk correlation and configuration drift detection, all in one small CLI.**

Made by **Kemal Damsara** &lt;kemaldamsara2001@gmail.com&gt;.

**Status:** finished and stable. The current release is 1.0.5, which fixes bugs found
in 1.0.0 to 1.0.4. Later releases only fix reported bugs.

`deb-sec-audit scan` runs the native checks of the machine it is on.

- **Linux:**
  - kernel `sysctl` settings
  - the OpenSSH daemon, including `Include` drop-ins and `sshd -T`
  - the firewall (ufw, firewalld or nftables) and SUID/SGID binaries
  - AppArmor or SELinux
  - automatic security updates (APT, dnf-automatic or SUSE)
  - `/tmp` and `/dev/shm` mount options
  - `systemd` sandboxing
  - OSV advisories for every installed package, resolved through the distribution's
    **source** packages
- **Windows 10/11 and Server 2016+:**
  - firewall profiles, Microsoft Defender (or another registered antivirus) and
    signature age
  - BitLocker, Secure Boot and memory integrity
  - Windows Update policy and patch age
  - SMBv1 and RDP Network Level Authentication
  - UAC, LSA protection and WDigest
  - Guest and Administrator accounts, password and lockout policy
  - listening sockets
  - the **Windows CVEs this build has not fixed yet**, from the Microsoft Security Update
    Guide, with the KB that fixes each one
- **macOS 12+:**
  - FileVault, Gatekeeper and SIP
  - Application Firewall and stealth mode
  - automatic Software Update settings
  - Remote Login, Screen Sharing, File Sharing and Remote Apple Events (OpenSSH controls
    too when Remote Login is on)
  - guest user, automatic login and screen lock
  - listening sockets
  - the **macOS CVEs fixed in releases newer than this Mac's version**, from the SOFA
    feed, scored with the CVSS in each CVE record

Every vulnerable Linux package, Windows component or missing macOS update is scored by
how reachable and confined it really is:
`R_eff = min(10, S_base × W_net × W_sand × W_kern)`. CVEs known to be exploited in the
wild (CISA KEV or the vendor's own flag) are always CRITICAL. On every OS, results go to
the terminal, JSON, drift baselines, a dry-run remediation script (bash, or PowerShell
on Windows) or **SARIF v2.1.0** for GitHub Code Scanning.

There is no AI and no heuristics: the same input always produces the same output.

---

## Supported platforms

### Linux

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

### Windows

Windows 10, Windows 11 and Windows Server 2016 or later, in cmd, PowerShell or Windows
Terminal.

How the facts are collected:

- One **read-only** Windows PowerShell 5.1 script (PowerShell 7 is used if 5.1 is
  missing) gathers everything as one line of JSON. All controls are then evaluated in
  Python, so the rules are unit-tested.
- The script runs as plain text with `-Command`, never as an encoded command, so
  process-creation logs show exactly what ran.
- A scan takes about 10 seconds.
- No administrator rights are needed. Without elevation, BitLocker status comes from
  Explorer's `System.Volume.BitLockerProtection` property; an elevated terminal adds
  `Get-BitLockerVolume` detail.
- Sockets are reported with their owning process, and `svchost` sockets also with their
  services (for example `svchost (RpcEptMapper,RpcSs)`). UDP endpoints in the dynamic
  port range are left out so drift diffs stay quiet.

The **Windows CVE scan** compares the installed build (`10.0.<build>.<UBR>`) with the
Microsoft Security Update Guide for the exact product, for example
`Windows 11 Version 24H2 for x64-based Systems` or `Windows Server 2025 (Server Core
installation)`. It lists every CVE that a newer update fixes, with Microsoft's severity,
the CVSS score and the KB to install. See [OS CVE scanning](#os-cve-scanning-windows-and-macos).
`win.updates.recent` (latest installed update within 45 days) and `win.updates.auto`
(updates not disabled or paused) still audit the update settings.

### macOS

macOS 12 Monterey or later, on Intel or Apple silicon.

- Only built-in read-only tools are used: `fdesetup`, `spctl`, `csrutil`,
  `socketfilterfw`, `launchctl`, `sysadminctl`, `netstat`, `lsof` and `sw_vers`.
- Preference plists are read too. Values set by configuration profiles
  (`/Library/Managed Preferences`) take precedence over local ones.
- When Remote Login is on, the OpenSSH controls run against `/etc/ssh/sshd_config`
  exactly as on Linux.
- No root is needed. Under `sudo`, socket owners of every user and `sshd -T` become
  available.
- The **macOS CVE scan** lists the CVEs fixed in every release of the installed major
  version that is newer than this Mac (26.7.3 for a Mac on 26.7.2), and flags a major
  version Apple no longer patches. See
  [OS CVE scanning](#os-cve-scanning-windows-and-macos).

### Everywhere

`diff`, `cache-stats`, `clear-cache`, `--help` and `--version` work on every OS, and
snapshots from any OS can be diffed anywhere. The advisory cache lives in the per-OS
user cache directory: `~/.cache` on Linux, `~/Library/Caches` on macOS and
`%LOCALAPPDATA%` on Windows. On another OS, such as FreeBSD, `scan` prints a notice and exits 0, and
`--json` reports `"supported": false`.

## Why this exists

| Gap | What typical tools do | What `deb-sec-audit` does |
|-----|-----------------------|---------------------------|
| **Severity without context** | A HIGH CVE in a loopback-only, sandboxed daemon gets the same rating as one bound to `0.0.0.0` with no confinement. | It correlates CVEs with sockets, `systemd` sandboxing and kernel posture to produce a policy **tier** and a numeric **R_eff** score, with the full arithmetic in every finding. |
| **Upstream vs distro versions** | Generic scanners compare upstream versions and flag backported fixes as vulnerable. | It queries OSV with the exact ecosystem and the **source** package and version, including RPM epochs. Every binary built from that source gets the advisories, de-duplicated per package. |
| **"Is this PC patched?"** | Windows and macOS audits stop at "updates are turned on". | It checks the installed build against Microsoft's and Apple's own security data and lists each CVE still open, the update that fixes it, and whether it is exploited in the wild. |
| **Config precedence surprises** | Tools grep `sshd_config` and miss the cloud-init drop-in that re-enables password logins. | It follows OpenSSH **first-match-wins** across `Include`d files (or uses `sshd -T` when run as root) and reports the `file:line` that set each value. |
| **One OS only** | Debian-only, RHEL-only or Windows-only scripts, each with its own output format. | One CLI picks the package manager, MAC module, firewall and update mechanism from `/etc/os-release`, and audits Windows and macOS natively. All three produce the same report, baseline, SARIF and remediation formats. |
| **Point-in-time audits** | You run a report once, and then nobody notices when settings change. | It saves deterministic JSON baselines, and `diff` exits non-zero on drift (CI and cron friendly). |
| **No CI integration** | Results stay in a terminal. | `--sarif-out` writes schema-valid SARIF v2.1.0 that GitHub Code Scanning can ingest. |
| **Unsafe auto-fix** | Tools edit `/etc` or the registry in place during a scan. | A scan never changes the system. It writes a **dry-run-by-default** `remediate.sh` or `remediate.ps1` that backs everything up first (and validates `sshd -t` before reloading). |
| **Fragile in containers** | Tools crash when `systemctl`, `ss`, `sshd` or `/sys` is missing. | Every probe degrades to `SKIP` (or falls back, as `/proc/net` does for a missing `ss`); the score only counts controls that were evaluated. |

## Architecture

```
                        ┌───────────────────────────────────────────┐
                        │   cli.py (typer) · banner.py · platforms  │
                        │ scan · monitor · schedule · diff · cache  │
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

On Windows and macOS, a different fact source feeds the same report model:

```
 windows.py   one read-only PowerShell script ──► JSON facts ──► pure Python rules ─┐
                                                                                    ├─► HardeningReport
 macos.py     fdesetup · spctl · csrutil · socketfilterfw · launchctl ·             │   ├─ drift.py baselines
              sysadminctl · netstat · lsof · preference plists ──► Python rules ────┘   ├─ remediate_windows.py (PowerShell)
                                                                                        ├─ remediate.py (bash, macOS-aware)
 windows_cve.py  build + KBs ─► Microsoft Security Update Guide ─┐                      └─ sarif.py · JSON · tables
 macos_cve.py    version     ─► SOFA feed + CVE records (CVSS)  ─┼─► CVEScanResult ─► correlator.py (ports, KEV)
 os_advisories.py               CISA KEV · SQLite feed cache    ─┘
```

## Installation

Requires Python 3.11+ on Linux, Windows or macOS. deb-sec-audit is not published on
PyPI: install it from the GitHub release or from the source code.

**From the release.** Download `deb_sec_audit-1.0.5-py3-none-any.whl` and `SHA256SUMS`
from the [1.0.5 release](https://github.com/MHKDAMSARA/Deb-sec-audit-CLI-build/releases/tag/v1.0.5)
into one folder. Check the wheel, then install it:

```bash
sha256sum -c --ignore-missing SHA256SUMS     # macOS: shasum -a 256 -c --ignore-missing SHA256SUMS
python3 -m venv .venv && . .venv/bin/activate
pip install deb_sec_audit-1.0.5-py3-none-any.whl
deb-sec-audit --version
```

On Windows, in PowerShell:

```powershell
(Get-Content SHA256SUMS) -match (Get-FileHash deb_sec_audit-1.0.5-py3-none-any.whl -ErrorAction Stop).Hash   # prints the line only if the file is intact
python -m venv .venv
.venv\Scripts\pip install deb_sec_audit-1.0.5-py3-none-any.whl
.venv\Scripts\Activate.ps1   # if PowerShell says running scripts is disabled, see below
deb-sec-audit --version
```

The `deb-sec-audit` command works in a terminal where the virtual environment is
active. In a new terminal, go to the folder that holds `.venv` (`cd` to it) and
activate it again: `. .venv/bin/activate` on Linux and macOS, or
`.venv\Scripts\activate` on Windows (cmd or PowerShell). If PowerShell says that
running scripts is disabled, run `Set-ExecutionPolicy -Scope Process RemoteSigned`
first; it allows scripts in that window only. You can also skip activation and run
`.venv/bin/deb-sec-audit` (Windows: `.venv\Scripts\deb-sec-audit`) from that folder.

The release files are built from the tagged commit by the
[release workflow](.github/workflows/release.yml) on GitHub's runners. With the
[GitHub CLI](https://cli.github.com/),
`gh attestation verify deb_sec_audit-1.0.5-py3-none-any.whl --repo MHKDAMSARA/Deb-sec-audit-CLI-build`
proves which workflow and commit built the wheel.

**With pipx**, straight from the release tag:

```bash
pipx install git+https://github.com/MHKDAMSARA/Deb-sec-audit-CLI-build.git@v1.0.5
```

**From the source code**, to read, test or change it:

```bash
git clone https://github.com/MHKDAMSARA/Deb-sec-audit-CLI-build.git
cd Deb-sec-audit-CLI-build
python3 -m venv .venv && . .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -e ".[dev]"        # or: pip install .   /   make install
deb-sec-audit --version
```

The runtime dependencies are `typer`, `rich` and `httpx`, plus the standard library.
There are no AI or LLM libraries.

**Proxies and company certificates.** CVE lookups honour `HTTPS_PROXY`, `HTTP_PROXY` and
`NO_PROXY`. TLS certificates are checked against the bundled Mozilla roots **and** the
operating system's trust store (Windows certificate store, `/etc/ssl/certs`, macOS
system roots). A company proxy that inspects HTTPS therefore works once its root is
installed the usual way. `SSL_CERT_FILE=/path/to/extra.pem` adds another bundle.
Certificate checks are never turned off. To scan with no network at all, see
`--offline` and the [cache](#cache-management).

> **Tip:** Run as root (`sudo -E .venv/bin/deb-sec-audit scan`) for complete results.
> Without root, `sshd -T`, AppArmor profile lists, firewall status and socket owner
> names may be unreadable. Those checks fall back (for example, static `sshd_config`
> parsing) or report `SKIP`, never a false failure. On Windows, an elevated terminal
> ("Run as administrator") adds BitLocker detail; on macOS, `sudo` adds every user's
> socket owners and `sshd -T`.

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
deb-sec-audit scan --policy deb-sec-audit.toml   # your thresholds, waivers, switched-off controls
deb-sec-audit scan --html-out report.html        # one self-contained HTML report
deb-sec-audit monitor --state-dir DIR            # scheduled form: history, drift, OS log line
deb-sec-audit schedule --time 03:00              # installer for a daily monitor run
```

The same commands work in Windows cmd and PowerShell and on macOS. There, `scan` runs the
native Windows or macOS controls and the OS CVE scan; `--offline` reads the cached
Microsoft or Apple data, `--skip-cve` skips the OS CVE scan, and `--remediate-out`
writes PowerShell on Windows.

```powershell
deb-sec-audit scan --save-baseline baseline.json --sarif-out results.sarif --remediate-out remediate.ps1
```

In Windows PowerShell 5.1 (`powershell.exe`, which comes with Windows), `>` converts
the text of other programs: `deb-sec-audit scan > report.txt` saves broken table lines,
and `--json > report.json` saves the file as UTF-16, which some JSON tools cannot read.
There, write reports with `--html-out` or `--sarif-out`, or let `cmd` do the redirect,
which keeps the output as it is: `cmd /c "deb-sec-audit scan --json > report.json"`.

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

- changed controls (`regressed`, `improved` or `changed`): kernel, SSH, MAC, update,
  mount and systemd on Linux, and every Windows and macOS control
- newly opened and closed listening ports
- newly introduced and patched package advisories

It ignores timestamps, hostnames and the distro metadata. A control that is `SKIP` in
either snapshot is not counted as drift.

### Organisation policy: thresholds, waivers, switched-off controls

Every company has its own rules. A policy file adapts the checks to them, and keeps
every exception visible and time-limited:

```bash
deb-sec-audit init-policy deb-sec-audit.toml     # commented template
deb-sec-audit scan --policy deb-sec-audit.toml   # or DEB_SEC_AUDIT_POLICY=deb-sec-audit.toml
```

```toml
[limits]
password_min_length = 12        # Windows win.password.min-length (default 14)
lockout_threshold_max = 10      # Windows win.lockout.threshold (default 5)
patch_max_age_days = 30         # Windows win.updates.recent (default 45)
signature_max_age_days = 7      # Windows win.antivirus.signatures
screen_lock_max_delay = 5       # macOS and Linux mac.screenlock, desktop.screenlock, seconds
screen_idle_max_seconds = 900   # Linux desktop.screenlock: lock after this much idle time
ssh_max_auth_tries = 4          # Linux and macOS ssh.MaxAuthTries

[controls]
disabled = ["win.accounts.administrator", "mac.sharing.*"]   # wildcards * and ?

[[waivers]]
id = "win.bitlocker.system"     # a control id, or a CVE / advisory id
reason = "Windows Home has no BitLocker; lab laptop without customer data"
expires = 2027-03-31
owner = "it-team"               # optional
```

- **Limits** change the thresholds of those controls. The remediation scripts set the
  policy values too, for example `net accounts /minpwlen:12`.
- **Disabled** controls are reported as `SKIP` ("disabled by policy") and left out of the
  score.
- **A waived control** is reported as `WAIVED`, with its reason and expiry date in the
  evidence. It is left out of the score and the remediation script, and SARIF marks
  it as an accepted suppression.
- **A waived CVE** leaves the risk ranking and `--fail-on-critical`, and is listed in the
  report's `policy` section.
- **Expired waivers** count as failures again. A waiver ending within 14 days is flagged.
  Policy entries that matched nothing on this computer are listed, so one file can
  serve Linux, Windows and macOS.
- **Strict validation.** A typo (`pasword_min_length`), a missing reason or expiry, or
  an out-of-range number stops the scan with exit code 3, so a policy can never be
  weakened silently.
- **Encoding.** Files saved with a UTF-8 BOM (Windows PowerShell 5.1, older Notepad)
  are fine.

### HTML report

```bash
deb-sec-audit scan --html-out report.html
```

One self-contained file for people who don't use a terminal:
- summary cards and a "What to fix first" list;
- OS updates, failed and waived controls with their fixes;
- every vulnerability with links to its advisory, and the policy in force.

It has no JavaScript and loads nothing from the internet, so it opens offline and in
email, works in light and dark mode, and prints cleanly to PDF. It is rendered from
the same data as `--json`. Every value from the scanned computer or an advisory feed is
escaped, and only `http(s)` links are made clickable.

### Scheduled scans

`monitor` is the scheduled form of `scan`. Each run keeps history, compares with the
known-good state and writes one line to the operating system's log:

```bash
deb-sec-audit monitor --state-dir /var/lib/deb-sec-audit [--policy FILE] [--keep 30]
```

```
STATE_DIR/
  baseline.json            saved by the first run (the known-good state); replace it to re-baseline
  latest.json .html .sarif the newest report
  reports/<UTC time>.*     every run (the newest --keep runs are kept), plus a .drift.json
  history.jsonl            one summary line per run: score, failures, open CVEs, exploited, drift
```

The log line goes to syslog through `logger` on Linux and macOS, and to the Windows
Application event log through `eventcreate`: source `deb-sec-audit`, event 100 when
all is well, 101 when there is drift, a CRITICAL risk or an exploited CVE. That makes
it easy to forward to a SIEM. `--fail-on-drift` and `--fail-on-critical` also turn
them into exit codes. The state directory is created readable by its owner and group
only. On Windows the installer creates the folder for Administrators and SYSTEM only,
and stops if it already exists as a link (junction) or belongs to another user: in
`C:\ProgramData` any user can create folders, and the daily job writes and deletes files
there as SYSTEM. Only the run files it wrote itself are ever deleted when old runs are
rotated.

`schedule` writes the installer that runs `monitor` every day as root or SYSTEM:

```bash
deb-sec-audit schedule --time 03:00 [--policy FILE] [--state-dir DIR] [--offline | --skip-cve]
bash install-schedule.sh              # dry-run: shows exactly what would be installed
sudo bash install-schedule.sh --apply # install;  --remove uninstalls (reports are kept)
```

`schedule` does not replace an installer that is already there, because you may have
reviewed or changed it; `--force` writes a new one. On Windows, `schedule` prints the
commands with the installer's full path, because an elevated PowerShell opens in another
folder. That path must not contain `[` or `]`, which Windows PowerShell reads as
wildcards, or `%NAME%`, which cmd reads as a variable even inside quotes: either could
make the printed command run a different script. An elevated PowerShell may not see a
network drive that was mapped without elevation, so write the installer to a local
folder.

The job does not start in the current folder, so a relative `--state-dir` or `--policy`
becomes a full path. An installer for another computer (`--for`) needs full paths for
that computer. On Windows, the job's paths must not contain `%NAME%` either, because
Task Scheduler reads it as a variable.

| OS | What is installed |
|----|-------------------|
| Linux | `deb-sec-audit-monitor.service` + `.timer` (systemd, `Persistent=true`, 15-minute random delay); without systemd, the crontab line to use instead |
| macOS | `/Library/LaunchDaemons/io.github.mhkdamsara.deb-sec-audit.monitor.plist` (launchd, bash 3.2 compatible installer) |
| Windows | Task Scheduler task "deb-sec-audit daily scan" running as SYSTEM, from `install-schedule.ps1 -Apply` in an elevated PowerShell (`-Remove` uninstalls). The state folder is restricted to Administrators and SYSTEM. |

The job runs the same Python installation that wrote the installer
(`python -m deb_sec_audit monitor ...`), so it works from a virtualenv or pipx too.
That installation then runs as root or SYSTEM every day, so whoever can change it can
change what runs. For a scheduled job, install deb-sec-audit where only administrators
can write, for example `sudo python3 -m venv /opt/deb-sec-audit` and
`sudo /opt/deb-sec-audit/bin/pip install deb_sec_audit-*.whl` (the wheel from a GitHub
Release) on Linux and macOS, or a
Python installed for all users under `C:\Program Files` on Windows. The dry-run shows
the program path before anything is installed.
`--for linux|windows|macos` writes an installer for another computer instead; that one
runs `deb-sec-audit` from the `PATH`.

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
      - run: pipx install git+https://github.com/MHKDAMSARA/Deb-sec-audit-CLI-build.git@v1.0.5
      - run: deb-sec-audit scan --sarif-out deb-sec-audit.sarif
      - uses: github/codeql-action/upload-sarif@v4
        with:
          sarif_file: deb-sec-audit.sarif
```

Code scanning must be available for the repository: it is free for public repositories
and needs GitHub Code Security on private ones. Each host gets its own
`automationDetails` category (`deb-sec-audit/<hostname>/`), so several hosts can upload
to one repository. Package results point at the package database: `var/lib/dpkg/status`,
`var/lib/rpm/rpmdb.sqlite` or `lib/apk/db/installed`. Windows and macOS CVE results
point at where the OS records its build (the `CurrentVersion` registry key or
`SystemVersion.plist`), link to the Microsoft or Apple advisory, name the update that
fixes them, and carry an `exploited-in-the-wild` tag where it applies.

### Cache management

```bash
deb-sec-audit cache-stats            # entries, fresh/stale counts, schema, size, ecosystems, feeds
deb-sec-audit clear-cache
DEB_SEC_AUDIT_CACHE_DB=/srv/osv.db deb-sec-audit scan --offline   # or --cache-db PATH
```

Online scans refresh entries older than 24 hours. `--offline` accepts stale entries and
reports any source package that was never cached. The same SQLite file (schema v3) also
holds the Windows and macOS advisory feeds; see
[OS CVE scanning](#os-cve-scanning-windows-and-macos) for how long each is kept.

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
  (when it turns `ip_forward` off, it also sets `accept_redirects` to 0 again for `all`
  and `default`, because the kernel turns ICMP redirects back on at that moment; it does
  not when the policy waived or switched off the `accept_redirects` control)
- writes SSH fixes to `/etc/ssh/sshd_config.d/00-deb-sec-audit.conf`, but only when its
  `Include` comes before the directives being fixed; otherwise it prepends them to
  `sshd_config`
- keeps the settings an earlier run wrote when it writes one of its drop-ins again,
  except those for controls the policy now waives or switched off
- runs `sshd -t`, and **restores the backup automatically** if validation fails
- reloads `ssh.service` (Debian/Ubuntu) or `sshd.service` (RHEL/SUSE), whichever exists,
  if it is running (an sshd started from a socket reads the new settings when it starts);
  an sshd that runs another way, for example without systemd, gets a warning to restart
  it by hand
- Debian/Ubuntu: installs `unattended-upgrades` and writes the late-sorting APT drop-in
  `99zz-deb-sec-audit-auto-upgrades` (APT keeps the last value it reads)
- RHEL family: installs `dnf-automatic` (or `dnf5-plugin-automatic`), sets
  `apply_updates = yes` and `upgrade_type = security`, and enables the timer
- leaves AppArmor, SELinux, mount, firewall, SUID, systemd and SUSE update findings,
  and the laptop controls (disk encryption, Secure Boot, screen lock, automatic login), as
  commented manual-review guidance with the exact setting or file to change
- logs a warning and continues when a step cannot run (for example, no systemd in a
  container)

#### Windows (`remediate.ps1`)

```powershell
deb-sec-audit scan --remediate-out remediate.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File .\remediate.ps1          # DRY-RUN
powershell -NoProfile -ExecutionPolicy Bypass -File .\remediate.ps1 -Apply   # elevated PowerShell, after cd to this folder
```

The script is written in UTF-8 with BOM and CRLF line endings, so Windows PowerShell 5.1
reads it correctly.

- **Elevation:** `-Apply` is refused outside an elevated PowerShell, and on any OS other
  than Windows. The dry-run also works in PowerShell 7 on Linux or macOS, so the script
  can be reviewed there.
- **Backups first:** before any change it exports each registry key it touches
  (`reg.exe export`), the firewall policy (`netsh advfirewall export`) and the local
  security policy (`secedit /export`). They go to
  `%ProgramData%\deb-sec-audit\backups\<timestamp>\`, readable by Administrators and
  SYSTEM only.
- **Automatic fixes:**
  - turns the failing firewall profiles on and blocks inbound by default
  - restarts Defender real-time protection and updates its signatures
  - re-enables automatic updates
  - removes SMBv1 (client and server)
  - requires RDP NLA
  - restores UAC and enables LSA protection (`RunAsPPL=2` on Windows 11 22H2+)
  - turns WDigest plaintext credentials off
  - disables Guest
  - sets `net accounts /minpwlen:14 /lockoutthreshold:5`
- **Manual review only:** BitLocker, Secure Boot, memory integrity, Tamper Protection,
  installing updates, the built-in Administrator account and third-party antivirus.
  These are listed with instructions, because changing them blindly can lock people out
  or leave a machine unable to boot. When the CVE scan found missing updates, the list
  starts with `[os.updates]`: the KBs to install and a Microsoft Update Catalog link.
- **Robustness:** a failing step logs a warning and the script continues. At the end it
  says whether a restart is needed.

#### macOS (`remediate.sh`)

```bash
deb-sec-audit scan --remediate-out remediate.sh
./remediate.sh                 # DRY-RUN (bash 3.2 compatible, as shipped with macOS)
sudo ./remediate.sh --apply
```

- **Automatic fixes** (plists are backed up first):
  - Application Firewall and stealth mode (`socketfilterfw`)
  - Gatekeeper (`spctl --global-enable`, or `--master-enable` on older releases)
  - the failing Software Update settings (`defaults write`)
  - Guest user off, automatic login and `/etc/kcpassword` removed
  - the SSH settings when Remote Login is on, without GNU `sed -i`; launchd starts
    `sshd` per connection, so no reload is needed
- **Left to their configuration profile:** settings that a profile manages.
- **Manual review only:** FileVault, SIP, screen lock and sharing services, plus
  `[os.updates]` (the missing macOS releases and `softwareupdate --install --all
  --restart`) when the CVE scan found any. Installing OS updates restarts the Mac, so the
  script never does it.

## Checks performed

### Linux

| Area | Controls |
|------|----------|
| Kernel (`/proc/sys`) | `kernel.randomize_va_space=2`, `kernel.yama.ptrace_scope>=1`, `net.ipv4.ip_forward=0`, `net.ipv4.conf.all.accept_redirects=0` (and `default` = 0 when forwarding is off, because interfaces follow it), `net.ipv4.tcp_syncookies=1`, `net.ipv4.conf.all.rp_filter=1`, `fs.suid_dumpable=0` |
| SSH | `PermitRootLogin no`, `PasswordAuthentication no`, `X11Forwarding no`, `PermitEmptyPasswords no`, `MaxAuthTries <= 4`, `ClientAliveInterval > 0`. See [SSH precedence](#ssh-precedence) for how values are resolved. |
| Firewall | `ufw status` is active, `firewall-cmd --state` reports `running`, or `nft list ruleset` has an `input`/`prerouting` hook |
| Privilege surface | SUID/SGID regular files in `/usr/bin`, `/usr/sbin`, `/bin`, `/sbin` that are not on the stock Debian/RHEL/SUSE/Alpine allowlist |
| Mandatory access control | The kernel's active LSM list (`/sys/kernel/security/lsm`) decides which module is audited; the distro default is used when that list is unreadable or names neither. **AppArmor:** `apparmor.enabled` and `apparmor.enforce` (at least one profile enforcing, none in complain mode). **SELinux:** `selinux.enabled`, `selinux.enforcing` (`/sys/fs/selinux/enforce` = 1) and `selinux.config` (`SELINUX=enforcing`). Distros with no default MAC get `mac.lsm`. |
| Automatic updates | **Debian/Ubuntu:** `APT::Periodic::Update-Package-Lists "1"` and `APT::Periodic::Unattended-Upgrade "1"`, evaluated with APT's **last-value-wins** rule (via `apt-config dump` when available), and `unattended-upgrades` must be installed. **RHEL family:** `dnf-automatic-install.timer` enabled, or a `dnf(5)-automatic` timer enabled with `apply_updates = yes`. **SUSE:** YaST automatic online update or `transactional-update.timer`. |
| Mounts (`/proc/mounts`) | `/tmp` and `/dev/shm` are separate mounts with `nodev`, `nosuid` and `noexec` |
| Network | `ss -tulnp`, or `/proc/net/{tcp,tcp6,udp,udp6}` with `/proc/<pid>/fd` owner lookup when `ss` is missing: protocol, bind address and port, owning process and PID, and public vs loopback exposure |
| systemd | `NoNewPrivileges`, `ProtectSystem`, `ProtectHome`, `PrivateTmp` for active `ssh`/`sshd`, `nginx`, `apache2`/`httpd`, `postgresql`, `mysql`/`mysqld`/`mariadb`, `docker` and `redis-server`/`redis` units. Aliases are merged by unit `Id`, and each unit is classed `strict`, `partial` or `none`. |
| Laptops and desktops | `disk.encryption`: `/`, a separate `/home` or `/var`, and every swap area are on dm-crypt (LUKS1/2, plain, BitLocker), ZFS native encryption or a ZFS pool on LUKS, through any LVM or RAID layers (`/proc/self/mountinfo`, `/sys/class/block/*/dm/uuid` and `slaves`); zram swap counts as encrypted. HIGH on laptops, MEDIUM on desktops. `boot.secureboot`: the `SecureBoot` EFI variable is 1 and the firmware is not in setup mode; legacy BIOS boot fails (MEDIUM). `desktop.screenlock`: GNOME, Cinnamon and MATE (`gsettings`) or KDE Plasma (`kscreenlockerrc`) lock after at most 15 minutes idle and ask for the password within 5 seconds (MEDIUM). `login.autologin`: no automatic or timed login in GDM, LightDM or SDDM, and no `agetty --autologin` (or `-a`) console override for a `getty@` or `autovt@` unit (HIGH). |

**Which machines get the laptop controls.** The machine type is read from files and
shown in the summary (`Machine:`) and the JSON report (`form_factor`):

- **container:** `/.dockerenv`, `/run/.containerenv`, `container=` in PID 1's
  environment, or an overlay root whose lower layers are not visible (an overlay root
  over a local disk, as on live sessions or `overlayroot`, is still a computer);
- **WSL:** `microsoft` or `WSL` in the kernel release;
- **virtual machine:** the CPU's `hypervisor` flag, or a hypervisor or cloud vendor in DMI;
- otherwise the **DMI chassis type** says laptop, desktop or server, and a system battery
  marks a laptop whose firmware names no chassis.

`disk.encryption` and `boot.secureboot` are evaluated on physical laptops and desktops
only; elsewhere they are `SKIP`, with the reason. Screen lock and automatic login are
evaluated wherever a desktop or a graphical login manager is installed, virtual machines
included. Run as root with no `sudo` caller, as the daily job does, the screen lock of
every login account is read, each through `runuser` as that user.

### Windows

| Control | Passes when | Sev |
|---------|-------------|-----|
| `win.firewall.{domain,private,public}` | the profile is on (effective `ActiveStore` policy) and inbound is not allowed by default; fails if the `MpsSvc` service is stopped | HIGH |
| `win.antivirus.realtime` | Microsoft Defender real-time protection is on, or another Security Center antivirus reports on | HIGH |
| `win.antivirus.signatures` | Defender signatures ≤ 7 days old (or Security Center reports a third-party product up to date) | MEDIUM |
| `win.defender.tamper-protection` | Tamper Protection is on (n/a when another antivirus is active) | MEDIUM |
| `win.bitlocker.system` | the system drive is BitLocker / Device Encryption protected | HIGH |
| `win.secureboot` | UEFI Secure Boot is on (legacy BIOS boot fails) | MEDIUM |
| `win.memory-integrity` | HVCI is running (`Win32_DeviceGuard`) | MEDIUM |
| `win.updates.auto` | no `NoAutoUpdate=1` / notify-only `AUOptions=2` policy, the Windows Update service is not disabled, and updates are not paused | HIGH |
| `win.updates.recent` | the newest installed update (`Get-HotFix`) is ≤ 45 days old | HIGH |
| `win.smb1.server` / `win.smb1.client` | SMBv1 is disabled or not installed | HIGH / MEDIUM |
| `win.rdp.nla` | Remote Desktop is off, or Network Level Authentication is required (Group Policy values take precedence) | HIGH |
| `win.uac.enabled` / `win.uac.admin-prompt` / `win.uac.secure-desktop` | `EnableLUA=1`, administrators are prompted (`ConsentPromptBehaviorAdmin≠0`), prompts use the secure desktop | HIGH / MEDIUM / LOW |
| `win.lsa.protection` | `RunAsPPL` (or `RunAsPPLBoot`) is 1 or 2 | MEDIUM |
| `win.credentials.wdigest` | `UseLogonCredential` is not 1 (no plaintext passwords in LSASS) | HIGH |
| `win.accounts.guest` / `win.accounts.administrator` | the built-in Guest (RID 501) / Administrator (RID 500) is disabled | MEDIUM / LOW |
| `win.password.min-length` | ≥ 14 characters (`net accounts`, parsed by position in non-English output) | MEDIUM |
| `win.lockout.threshold` | 1–5 invalid attempts (MEDIUM when lockout is off entirely) | LOW |

### macOS

| Control | Passes when | Sev |
|---------|-------------|-----|
| `mac.filevault` | `fdesetup status` reports FileVault on | HIGH |
| `mac.gatekeeper` | `spctl --status`: assessments enabled | HIGH |
| `mac.sip` | `csrutil status`: enabled (a custom configuration fails) | HIGH |
| `mac.firewall` / `mac.firewall.stealth` | Application Firewall on / stealth mode on | HIGH / MEDIUM |
| `mac.updates.check` / `.download` / `.security` / `.macos` | `AutomaticCheckEnabled`, `AutomaticDownload`, `CriticalUpdateInstall` + `ConfigDataInstall`, `AutomaticallyInstallMacOSUpdates` are on (macOS defaults apply when unset) | MEDIUM / MEDIUM / HIGH / MEDIUM |
| `mac.sharing.{remote-login,screen-sharing,file-sharing,remote-apple-events}` | the launchd service is disabled and its port (22, 5900, 445, 3031) is not listening | MEDIUM (LOW for Apple Events) |
| `mac.accounts.guest` / `mac.accounts.autologin` | Guest user off / no `autoLoginUser` | MEDIUM / HIGH |
| `mac.screenlock` | a password is required immediately or within 5 seconds (`sysadminctl -screenLock status`) | MEDIUM |
| `ssh.*` | the six OpenSSH controls above, when Remote Login is on | as on Linux |

Every control carries a severity (LOW to CRITICAL) and an `evidence` string saying where
its value came from: a `file:line`, a command, a registry value or a compiled-in default.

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

## OS CVE scanning (Windows and macOS)

OSV has no advisories for the Windows and macOS operating systems, so `scan` asks the
vendors' own data instead.

**Windows.** The collector reads the build, `UBR`, `DisplayVersion` (or `ReleaseId`),
installation type (client, server, Server Core), native CPU architecture and installed
KBs (`Get-HotFix`). From these it derives the product name the **Microsoft Security
Update Guide** uses, for example `Windows 11 Version 24H2 for x64-based Systems` or
`Windows Server 2022 (Server Core installation)`. Then, starting with the newest
monthly release:

1. It lists every CVE fixed for that product in that release, with Microsoft's severity,
   CVSS score and the KB articles and build numbers that fix it.
2. A CVE is **fixed** when the installed build is at least the lowest build of a regular
   security update that fixes it, or when one of its KBs is installed. Hotpatch updates
   count only when installed, because their build numbers sit below the month's
   cumulative update.
3. Cumulative updates contain every earlier fix, so the walk stops at the first month in
   which every CVE is fixed. It goes back at most 24 months.

A Windows version is reported as **no longer supported** when Microsoft has published a
month's Windows updates and none of them is for that version. Early in each month the
month's release already exists but has no Windows updates until Patch Tuesday, so such a
month does not count. The scan knows the updates are out once Windows Server is listed,
because every Patch Tuesday updates it.

Missing CVEs are grouped by component, taken from the CVE title (`Windows SMB Server
Remote Code Execution Vulnerability` → `Windows SMB Server`). That is what the
correlator matches to listening ports: SMB Server (445/139), Remote Desktop Services
(3389), RPC runtime (135), HTTP.sys and IIS (80/443), WinRM (5985/5986), DNS Server, LDAP,
Kerberos, DHCP, MSMQ, NFS, IKE, RRAS, SNMP and WSUS. Client-side components are never
matched to a port. Microsoft's severity sets the label (Important → HIGH); the CVSS
score is kept alongside.

**macOS.** The [SOFA](https://sofa.macadmins.io) feed (Mac Admins Open Source) lists
every macOS security release with the CVEs it fixes and which ones were actively
exploited. A CVE is missing when a release of the installed major version that is newer
than this Mac fixes it. A Rapid Security Response such as `26.2 (a)` sorts after `26.2`.
Each missing release becomes one finding. Apple publishes no CVSS, so each CVE is scored
from its CVE record: the vendor's score first, then CISA's ADP score, CVSS v3.x before
v4.0. Apple patches the three newest macOS versions, so an older one is reported as no
longer supported, as is a version missing from the feed.

**Exploited in the wild.** CISA's Known Exploited Vulnerabilities catalog, plus Apple's
own flags from SOFA, mark CVEs exploited in the wild. Any finding with one is CRITICAL
(see the [risk model](#risk-model)).

**Network endpoints and caching.** All requests are HTTPS GETs. Everything is cached in
the advisory SQLite file, so `--offline` reproduces the last online scan exactly. If
you run the tool behind a firewall, allow these hosts:

| Data | URL | Kept |
|------|-----|------|
| Microsoft release list | `api.msrc.microsoft.com/cvrf/v3.0/updates` | 24 hours |
| Fixed CVEs per product and month | `api.msrc.microsoft.com/sug/v2.0/en-US/affectedProduct` | until Microsoft revises that month |
| CVE titles and components | `api.msrc.microsoft.com/sug/v2.0/en-US/vulnerability` | 7 days |
| macOS releases and CVEs | `sofafeed.macadmins.io/v1/macos_data_feed.json` | 24 hours |
| CVSS for macOS CVEs | `raw.githubusercontent.com/CVEProject/cvelistV5/...` | 7 days (1 day while unscored) |
| Exploited CVEs | `www.cisa.gov/.../known_exploited_vulnerabilities.json` | 24 hours |

A typical first scan takes about 5 seconds on an up-to-date Windows PC and about 15
seconds on one that is a month behind; scans after that come from the cache.
`cve.os_patch` in the JSON report holds the installed and latest build or version, the
latest update, the missing updates, the releases checked and whether the release is
still supported.

## Risk model

Each vulnerable package (Windows: component; macOS: missing update) gets two
deterministic ratings.

### 1. Policy tier (`effective_risk`)

This tier is used for gating (`--fail-on-critical`). An advisory known to be exploited
in the wild (CISA KEV, or Microsoft's or Apple's own flag) makes the finding
**CRITICAL** whatever its exposure. Otherwise:

| Exposure | Sandboxed (`NoNewPrivileges=yes` + `ProtectSystem=strict\|full`) | Tier |
|----------|-------------------------------|------|
| Non-loopback (`0.0.0.0`, `::`, LAN IP) | no / unknown | **CRITICAL** |
| Non-loopback | yes | advisory severity **+1 tier** |
| Loopback only (`127.0.0.0/8`, `::1`) | yes | **LOW** |
| Loopback only | no / unknown | advisory severity |
| No attributed socket | n/a | advisory severity |

Sockets are attributed to a Linux package by process name or the unit's main PID, and to
a Windows component by port. Sandboxing is not assessed on Windows or macOS (it counts
as unknown).

### 2. Numeric score (`effective_score`)

This score is used for ranking:

```
R_eff = min(10.0, S_base × W_net × W_sand × W_kern)
```

| Factor | Value |
|--------|-------|
| `S_base` | The package's highest advisory base score. This is the CVSS base score when the severity came from CVSS (macOS CVEs, most Linux advisories), otherwise the band midpoint of the distro, vendor (Microsoft) or database rating (LOW 2.0, MEDIUM 5.5, HIGH 8.0, CRITICAL 9.5). Unrated advisories count as 5.5, but only when nothing in the package is rated. |
| `W_net` | `1.30` non-loopback listener · `1.00` local CLI/IPC (no listener) · `0.50` loopback-only listener |
| `W_sand` | `0.70` strict systemd sandbox · `1.00` partial sandbox or no daemon · `1.25` unsandboxed or unknown active daemon |
| `W_kern` | Linear from `0.85` (100% of kernel CIS controls pass) to `1.15` (0%), rounded to 3 decimals; `1.00` if no kernel control could be read |

The product is computed in exact decimal arithmetic, capped at 10.0 and rounded half-up
to one decimal. Every finding includes `base_score`, `effective_score`, the
`multipliers`, a `score_breakdown` such as `5.5 x 1.30 x 1.25 x 0.979 = 8.7498125 -> 8.7`,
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
      A U D I T   v1.0.5
      Linux · Windows · macOS security auditor
      by Kemal Damsara <kemaldamsara2001@gmail.com>

╭───────────────────────────────── deb-sec-audit 1.0.5 ──────────────────────────────────╮
│ Host: web-01.example    OS: Rocky Linux 9.5 (Blue Onyx)    Family: rhel (rpm)          │
│ OSV ecosystem: Rocky Linux:9    Machine: virtual machine                               │
│ CIS hardening score: 61.5%  (16 pass / 10 fail / 6 skipped)  Kernel CIS: 57% (W_kern   │
│ 0.979)                                                                                 │
│ Packages: 512 (512 source-resolved, 0 binary fallback)  Vulnerable: 23  Advisories: 61 │
│ (C:0 H:7 M:41 L:13 ?:0)  Unique CVEs: 88  Exploited in the wild: 0  Cache: 0 hit / 214 │
│ miss                                                                                   │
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

The same scan on Windows (excerpt):

```text
╭──────────────────────────────── deb-sec-audit 1.0.5 ─────────────────────────────────╮
│ Host: desk-01.example    OS: Windows 11 Pro 24H2 (build 26100.2605)                  │
│ CIS-style hardening score: 87.0%  (20 pass / 3 fail / 0 skipped)                     │
│ Microsoft patch level: 10.0.26100.2605  latest: 10.0.26100.3000 (KB5000300,          │
│ 2026-Nov)  1 update(s) missing                                                       │
│ Missing updates: KB5000300 (2026-Nov, build 10.0.26100.3000)                         │
│ OS CVEs not yet fixed: 412 (C:21 H:385 M:4 L:2 ?:0)  Exploited in the wild: 1        │
│ Cache: 1 hit / 1 miss                                                                │
╰──────────────────────────────────────────────────────────────────────────────────────╯
                                                  Hardening controls
┏━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━┓
┃ Status ┃ Control                        ┃ Sev  ┃ Expected             ┃ Actual              ┃ Evidence             ┃
┡━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━┩
│ FAIL   │ win.bitlocker.system           │ HIGH │ protection on        │ not protected (no   │ Explorer             │
│        │                                │      │                      │ BitLocker or Device │ System.Volume.BitLoc │
│        │                                │      │                      │ Encryption on this  │ kerProtection=0      │
│        │                                │      │                      │ volume)             │                      │
│ FAIL   │ win.password.min-length        │ MED  │ >= 14                │ 0 characters        │ net accounts (local  │
│        │                                │      │                      │                     │ account policy)      │
│ FAIL   │ win.rdp.nla                    │ HIGH │ RDP off, or NLA      │ Remote Desktop on   │ UserAuthentication=0 │
│        │                                │      │ required             │ without Network     │                      │
│        │                                │      │                      │ Level               │                      │
│        │                                │      │                      │ Authentication      │                      │
│ PASS   │ win.defender.tamper-protection │ MED  │ on                   │ on                  │ Get-MpComputerStatus │
│ PASS   │ win.lsa.protection             │ MED  │ RunAsPPL=1 or 2      │ on (RunAsPPL=2)     │ registry RunAsPPL    │
│ ...    │                                │      │                      │                     │                      │
└────────┴────────────────────────────────┴──────┴──────────────────────┴─────────────────────┴──────────────────────┘
                         Listening sockets
┏━━━━━━━┳━━━━━━━━━━━━┳━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━┓
┃ Proto ┃ Address    ┃ Port ┃ Process                      ┃ Exposure ┃
┡━━━━━━━╇━━━━━━━━━━━━╇━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━┩
│ tcp   │ 0.0.0.0    │ 135  │ svchost (RpcEptMapper,RpcSs) │ public   │
│ tcp   │ ::         │ 445  │ System                       │ public   │
│ tcp   │ 127.0.0.1  │ 8080 │ devserver                    │ loopback │
│ udp   │ 192.0.2.10 │ 137  │ System                       │ public   │
└───────┴────────────┴──────┴──────────────────────────────┴──────────┘
                              Correlated host risk (top 25)
┏━━━━━━━━━━┳━━━━━━━┳━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━┳━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━┓
┃ Risk     ┃ R_eff ┃ Base ┃ Component              ┃ Exposure ┃ Sandbox ┃ Context               ┃
┡━━━━━━━━━━╇━━━━━━━╇━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━╇━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━┩
│ CRITICAL │ 10.0  │ 9.5  │ Windows SMB Server     │ public   │ unknown │ Listens on a non-     │
│          │       │      │                        │          │         │ loopback interface... │
│ CRITICAL │ 8.0   │ 8.0  │ Windows Common Log     │ none     │ n/a     │ Known exploited in    │
│          │       │      │ File System Driver     │          │         │ the wild (CVE-...)    │
│ HIGH     │ 8.0   │ 8.0  │ Windows Kernel         │ none     │ n/a     │ No listening socket   │
│ ...      │       │      │                        │          │         │                       │
└──────────┴───────┴──────┴────────────────────────┴──────────┴─────────┴───────────────────────┘
Effective risk: CRITICAL=14  HIGH=201  MEDIUM=3  LOW=1   max R_eff: 10.0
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
| `scan` | 0 | completed (on an OS other than Linux, Windows or macOS: platform notice shown) |
| `scan --fail-on-critical` | 2 | at least one CRITICAL effective risk |
| `scan --policy` / `monitor --policy` | 3 | the policy file is missing or invalid (the message says where) |
| `diff` | 0 / 1 / 3 | clean / drift detected / unreadable or invalid snapshot |
| `monitor` | 0 / 1 / 2 / 3 | done / drift with `--fail-on-drift` / CRITICAL risk with `--fail-on-critical` / state directory or baseline unusable |
| `schedule`, `init-policy` | 0 / 3 | written / invalid value (such as `--time 25:00` or a broken policy file), file already there (without `--force`), or the file cannot be written there (for example a folder has the default installer name, or a Windows installer path has `[`, `]` or `%NAME%`), or a path the job cannot use (such as a relative `--state-dir` with `--for`) |
| any command | 2 | usage error, such as an unknown option, a missing argument or a file path that names a folder (the message starts with `Usage:`) |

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
- Windows fact sets in the collector's JSON shape (including PowerShell's unrolled
  one-element arrays and localized `net accounts` output)
- macOS `fdesetup`, `spctl`, `csrutil`, `socketfilterfw`, `launchctl` (both formats),
  `sysadminctl`, BSD `netstat` and `lsof -F` output, plus binary and XML plists
- mocked OSV HTTP transports and temporary SQLite caches
- a fake advisory server standing in for the Microsoft Security Update Guide (with
  OData paging and filters), SOFA, CVE records and CISA KEV
- the lab fixtures themselves

Every test gets its own temporary cache, and real network access is blocked: a test
that forgets to mock HTTP fails at once.

The suite runs on Linux, macOS and Windows; platform-specific tests are skipped
elsewhere. Where PowerShell or bash is available:

- the generated `remediate.ps1` is parsed by PowerShell's own parser and dry-run;
  outside Windows, `-Apply` must be refused
- the generated macOS `remediate.sh` passes `bash -n` and is dry-run

CI also:

- runs the suite on Windows and macOS (Apple silicon and Intel) runners, including a
  **live audit** of the runner
- runs the **live OS CVE scan** on each runner against Microsoft's and Apple's data,
  then repeats it with `--offline` and requires the same result from the cache
- checks the native report and validates its SARIF against the official OASIS SARIF
  2.1.0 schema
- **applies the remediation on the throwaway runner** (Windows, macOS, and Ubuntu 22.04
  and 24.04), then re-scans: every fix that takes effect at once must now pass (unless
  the script left it for manual review), and no control may regress
- smoke-tests the CLI in cmd and PowerShell
- scans the real distro containers and runs the Docker lab
- publishes failing tests and each live audit's results as annotations on the run, which
  anyone can read (downloading job logs needs admin rights on the repository)

## Limitations

- **No CVE scan where OSV has no data:** Fedora, CentOS Stream, Oracle Linux, Amazon
  Linux and Arch, and derivatives such as Linux Mint or Pop!_OS, still get every
  hardening check.
- **RHEL:** only `baseos` and `appstream` are queried.
- **SLES:** the Server product plus the Basesystem and Server Applications modules are
  queried; packages from other SUSE modules may be missed.
- **Containers:** kernel-level checks (sysctl, mounts, MAC) report the host kernel's or
  runtime's state, not the image's.
- **Linux laptop controls:**
  - Screen lock is read for GNOME, Cinnamon, MATE and KDE Plasma. Xfce, LXQt, Budgie,
    COSMIC and window managers are reported as `SKIP`.
  - Disk encryption means dm-crypt below the filesystem, ZFS native encryption, or a
    ZFS pool whose every device is on dm-crypt (`zpool list -v`).
    Home directories encrypted on their own (fscrypt, eCryptfs) do not count, because
    the rest of the disk stays readable.
  - A desktop whose firmware reports no chassis type and has no battery is `unknown`,
    and its disk encryption and Secure Boot are skipped; `[controls] disabled` and
    waivers work as for any control.
- **Service attribution:** package-to-service attribution uses a fixed mapping for the
  monitored units, plus process-name matching. Vulnerable shared libraries (for example
  `libssl3`) are rated as local/IPC, not by every daemon that links them.
- **APT fallback:** APT configuration is parsed statically when `apt-config` is
  unavailable, and `#include` and `#clear` directives are not evaluated in that case.
- **Windows and macOS:**
  - The controls are a curated, high-value subset of the CIS benchmarks, not the full
    benchmark.
  - The OS CVE scan covers the operating system itself: Windows components serviced by
    the cumulative update, and macOS releases. Installed applications (Office, .NET,
    Edge, Homebrew packages) are not scanned.
  - Windows: the Microsoft Security Update Guide API behind Microsoft's own portal is
    used, because the documented CVRF documents are about 20 MB per month; a CVE whose
    fix names no build number is counted as undetermined (`os_patch.undetermined`).
    Components are matched to ports by name, which is a fixed mapping.
  - macOS: only releases of the installed major version are compared, since Apple does
    not say which CVEs fixed in a newer major version also affect older ones. "Supported"
    means one of the three newest major versions in the SOFA feed.
  - Domain Group Policy overrides local fixes made by `remediate.ps1`.
  - The Security Center `productState` decoding used for third-party antivirus is
    undocumented (though stable for years).
  - macOS sharing services are detected through launchd overrides and their listening
    ports.

## Security, contributing and releases

- Found a vulnerability in the tool itself? Please report it privately: see
  [SECURITY.md](SECURITY.md).
- Contributions and real-world results are welcome: see
  [CONTRIBUTING.md](CONTRIBUTING.md).
- Downloads, checksums and release notes: the
  [Releases page](https://github.com/MHKDAMSARA/Deb-sec-audit-CLI-build/releases). How
  to check a download is under [Installation](#installation); every change is listed
  in [CHANGELOG.md](CHANGELOG.md).

## License

MIT © Kemal Damsara
