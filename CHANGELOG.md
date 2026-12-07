# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/).

## [1.0.0] - 2026-12-07

The first stable release: the finished tool. Later releases only fix reported bugs.
The development versions 0.1.0 to 0.7.0 are no longer offered; 1.0.0 contains all of
their work.

### What it does

`deb-sec-audit scan` audits the machine it runs on:

- **Linux** (Debian, Ubuntu, RHEL, Rocky Linux, AlmaLinux, SUSE, Alpine and more):
  kernel `sysctl` settings, the OpenSSH daemon, the firewall, SUID/SGID binaries,
  AppArmor or SELinux, automatic security updates, `/tmp` and `/dev/shm` mount options
  and `systemd` sandboxing; disk encryption and Secure Boot on laptops and desktops;
  the desktop screen lock and automatic login. Installed packages are checked against
  OSV advisories through the distribution's source packages, wherever OSV has data for
  the distribution.
- **Windows 10/11 and Server 2016+:** 23 controls, among them the firewall, Microsoft
  Defender, BitLocker, Secure Boot, memory integrity, Windows Update, SMBv1, RDP, UAC,
  LSA protection, WDigest and the password policy. It also lists the Windows CVEs the
  installed build has not fixed yet, from the Microsoft Security Update Guide, with the
  KB that fixes each one.
- **macOS 12+:** 16 controls (and the OpenSSH controls when Remote Login is on), among
  them FileVault, Gatekeeper, SIP, the Application Firewall, Software Update, sharing
  services, automatic login and screen lock. It also lists the macOS CVEs fixed in
  releases newer than the installed one, from the SOFA feed.

Each vulnerable package or component is scored by how reachable and confined it really
is: `R_eff = min(10, S_base × W_net × W_sand × W_kern)`. CVEs known to be exploited in
the wild (CISA KEV or the vendor's own flag) are always CRITICAL. Results go to the
terminal, JSON, a self-contained HTML report, SARIF v2.1.0 for GitHub Code Scanning,
drift baselines and a dry-run fix script (bash, or PowerShell on Windows). `monitor` and
`schedule` run the scan every day as root or SYSTEM and log drift to syslog or the
Windows event log. A policy file changes the limits, switches controls off and records
accepted risks with a reason and an expiry date. There is no AI and no heuristics: the
same input always produces the same output.

CI tests every change on Linux, Windows and macOS: the test suite on Python 3.11 to
3.14, live scans on Windows, on macOS (Apple silicon and Intel) and in containers of
8 Linux distributions, the daily job installed and run for real, and the Windows and
macOS fix scripts applied to throwaway runners.

### Security (changed since 0.7.0, the last development version)

- **Fix scripts keep feed text inside comments.** Release names and versions from SOFA
  and the Microsoft Security Update Guide, and check values from the system, were copied
  into comment lines of `remediate.sh` and `remediate.ps1` as they were. A line break in
  that text would have ended the comment and run the rest as a command, even in the
  dry-run. Every value is now kept on one line of printable characters. SOFA release
  names are cleaned when they are read, an invalid "latest" version falls back to a
  checked one, and Microsoft release IDs with anything but letters, digits and hyphens
  are ignored (every ID Microsoft has served, such as `2026-Nov` and `Dec-2026`, passes).
- **Windows folders that SYSTEM or an administrator writes to are checked first.**
  Any user may create folders in `C:\ProgramData`, so another user could create
  `deb-sec-audit\monitor` or `deb-sec-audit\backups` before an administrator, or put a
  junction there, and then read the reports or redirect what the daily SYSTEM job
  writes and deletes. `install-schedule.ps1 -Apply` and `remediate.ps1 -Apply` now stop
  when such a folder is a link or belongs to someone other than Administrators, SYSTEM
  or the administrator running the script. The folder's whole access list is replaced
  and read back, so no earlier entry is left: `icacls /grant:r` kept explicit entries,
  such as OWNER RIGHTS or Users, that were already on the folder. Failing to restrict
  access is now an error, not a warning. The monitor refuses a `reports` folder that is
  a link, and rotation deletes only the run files it wrote itself (`<time stamp>.json`
  and so on).
- The README now recommends a root-owned installation for scheduled scans, because the
  daily job runs the Python installation that wrote the installer as root or SYSTEM.

### Fixed (since 0.7.0)

- `disk.encryption`: a ZFS pool on LUKS devices counts as encrypted
  (`zpool list -v`); the pool used to be reported as unencrypted. When the pool's
  devices cannot be read, `/` is skipped instead of failed.
- A laptop with an overlay root over a visible local disk (live sessions,
  `overlayroot`) is no longer taken for a container, and its disk encryption is read
  from the lower disk.
- Users from LDAP, SSSD or systemd-homed are found through the system user database,
  so their screen lock is read.
- `desktop.screenlock` names the users whose settings could not be read, instead of
  passing on the others alone.
- `login.autologin` finds `--autologin=USER` and `-a USER`, and `autovt@` overrides;
  `--noclear` alone is not automatic login.
- LightDM: the old `[SeatDefaults]` section is read as `[Seat:*]`, and `[Seat:seat0]`
  wins over it. GDM: when several GDM files exist, the one its installed package ships
  is read.
- Windows: the patch level is "not determined" when the newest monthly release has no
  update that can be compared with the installed build, instead of "up to date".
- The risk score's arithmetic shows the exact product (`5.5 x 1.30 x 1.25 x 0.979 =
  8.7498125 -> 8.7`). It used to show the product rounded to three decimals
  (`8.750 -> 8.7`), which rounds to a different score than the one reported.

### Check the download

The release files are built from the tagged commit by the release workflow on GitHub's
runners. In the folder with the downloaded files:

```bash
sha256sum -c --ignore-missing SHA256SUMS     # macOS: shasum -a 256 -c --ignore-missing SHA256SUMS
gh attestation verify deb_sec_audit-1.0.0-py3-none-any.whl --repo MHKDAMSARA/Deb-sec-audit-CLI-build
```

Installation and use, including Windows: see the
[README](https://github.com/MHKDAMSARA/Deb-sec-audit-CLI-build#installation).
