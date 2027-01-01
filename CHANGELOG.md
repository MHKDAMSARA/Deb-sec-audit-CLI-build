# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/).

## [1.0.5] - 2027-01-01

A maintenance release. The tool works as in 1.0.4: the same checks, reports, fix
scripts and command help.

### Changed

- The source code and the tests no longer carry comments or docstrings. The help text
  of each command is now set where the command is defined, and `--help` prints the same
  text as before.

### Fixed

- The scan summary no longer relies on an `assert` to check that the Windows or macOS
  patch level is there. Python drops `assert` when it runs with `-O`; the check is now an
  ordinary one.

### Tests

- A security review of the whole code (subprocess calls, SQL, generated scripts, HTML
  escaping, file writes and links) found no other problems. The 583 tests pass.

### Check the download

The release files are built from the tagged commit by the release workflow on GitHub's
runners. In the folder with the downloaded files:

```bash
sha256sum -c --ignore-missing SHA256SUMS     # macOS: shasum -a 256 -c --ignore-missing SHA256SUMS
gh attestation verify deb_sec_audit-1.0.5-py3-none-any.whl --repo MHKDAMSARA/Deb-sec-audit-CLI-build
```

Installation and use, including Windows: see the
[README](https://github.com/MHKDAMSARA/Deb-sec-audit-CLI-build#installation).

## [1.0.4] - 2026-12-26

A bug-fix release. Code reviews of the 1.0.3 changes and of these fixes found the
problems below, and fixing them found the last one; two of the 1.0.3 fixes were not
complete.

### Fixed

- When the Linux fix script turns ICMP redirects off, it now also sets
  `net.ipv4.conf.default.accept_redirects` to 0. With IPv4 forwarding off, an interface
  accepts redirects when `all` or its own value is 1, and interfaces follow `default`,
  which is 1 unless someone changed it. So after 1.0.3 turned forwarding off on a Docker
  host, the interfaces still accepted redirects while the scan showed PASS. The
  `accept_redirects` check now also fails when forwarding is off and `default` is not 0,
  and says so, for example `0 (default: 1)`.
- The fix script no longer changes `accept_redirects` when the policy waived that
  control or switched it off, also while the control passes (on a Docker host,
  forwarding keeps it at 0). It only notes that turning forwarding off turns redirects
  back on.
- The advice that reports give for `ip_forward` now says to set `accept_redirects` to 0
  again afterwards, in that order. Following the old advice turned ICMP redirects back
  on.
- When the fix script writes one of its drop-ins again (sysctl or SSH), it keeps the
  settings an earlier run wrote there. Before, a later run with other failing controls
  replaced the file, so an earlier fix such as `PermitRootLogin no` was undone at the next
  reload or restart. Settings for controls the policy now waives or switched off are left
  out, so that, for example, an earlier `ip_forward = 0` does not turn forwarding off on a
  host that needs it. A `Match` block in the SSH drop-in is kept whole.
- On a Linux host without systemd, such as a container or a SysV-init system, the fix
  script now warns that sshd must be restarted by hand. 1.0.3 said that sshd was not
  running and would read the new settings when it starts, while a running sshd kept the
  old ones. The script also warns when sshd runs on a systemd host but not as its unit.
- If the fix script cannot create `/run/sshd`, it logs a warning and goes on, so that
  `sshd -t` runs and puts the backup back if the check fails. Before, the script stopped
  right after changing the SSH settings, without checking them.
- `schedule --for linux --policy /etc/dsa/policy.toml`, run on Windows, works now. 1.0.3
  kept the path, but first tried to read the file on the Windows computer, did not find
  it and stopped with exit code 3. A policy file for another computer is now checked when
  the job runs there; a policy file for this computer is still checked first.
- On Fedora and RHEL, a dry-run of the Linux fix script by a normal user no longer stops
  at the SSH part with an error: only root can read `sshd_config` there. The script now
  warns and goes on; run it with `sudo` (still a dry-run) to see the SSH changes.

### Tests

- New tests run the Linux fix script's dry-run in bash, and run the part that keeps an
  earlier run's settings on sample files.

### Check the download

The release files are built from the tagged commit by the release workflow on GitHub's
runners. In the folder with the downloaded files:

```bash
sha256sum -c --ignore-missing SHA256SUMS     # macOS: shasum -a 256 -c --ignore-missing SHA256SUMS
gh attestation verify deb_sec_audit-1.0.4-py3-none-any.whl --repo MHKDAMSARA/Deb-sec-audit-CLI-build
```

Installation and use, including Windows: see the
[README](https://github.com/MHKDAMSARA/Deb-sec-audit-CLI-build#installation).

## [1.0.3] - 2026-12-12

A bug-fix release. The problems were found by code reviews of the changes and by
applying the Linux fix script in CI. A security review of the whole tool found no
vulnerabilities.

### Fixed

- The Linux fix script no longer turns ICMP redirects back on. When it turned IPv4
  forwarding off, for example on a Docker host, the kernel set
  `net.ipv4.conf.all.accept_redirects` back to 1, so that control went from PASS to
  FAIL. The script now sets it to 0 right after `ip_forward`. Applying the script in CI
  found this.
- On Debian and Ubuntu, the Linux fix script creates `/run/sshd` before it checks the new
  SSH settings with `sshd -t`. When sshd starts from a socket (Ubuntu 24.04) and nobody
  has connected yet, the folder does not exist, so `sshd -t` failed and the script put
  the backup back and stopped. The script now reloads sshd only when it is running;
  otherwise sshd reads the new settings when it starts.
- `schedule --for linux` or `--for macos`, run on Windows, keeps a full `--policy` path
  such as `/etc/dsa/policy.toml`. It became `\etc\dsa\policy.toml` and was refused.
- On Windows, `schedule` accepts a path with two separate `%` signs again, such as a
  folder called `10% - 20% plans`; 1.0.2 refused it. Only a variable name between the
  signs, as in `Backup %DATE%`, is refused.
- A relative `--state-dir` becomes a full path in the scheduled job. The job starts in
  another folder (`/` or `C:\Windows\System32`), so it wrote its reports to another
  folder than the one the installer had restricted to administrators. An installer for
  another computer (`--for`) needs full paths for `--state-dir` and `--policy` and stops
  with exit code 3 without them.
- On Windows, `schedule` stops with exit code 3 when the job's state folder, policy file
  or Python path contains `%NAME%`. Task Scheduler replaces it with a variable, so the
  job would use another folder than the one the installer protects.
- `install-schedule.ps1` and `remediate.ps1` keep a curly apostrophe (’) as text.
  PowerShell ends a quoted string at it, so a path such as `C:\Users\Bob’s files`
  made the installer fail.
- `schedule` stops with exit code 3 when a path contains a line break or another control
  character, which could split a systemd unit line or a printed command. A Windows
  installer path that needs quotes may not end in `\`, which would hide the closing
  quote.
- `init-policy` on Windows says when its printed command must be pasted into PowerShell:
  cmd reads `%NAME%` in the path as a variable.
- `schedule` under a Cygwin or MSYS2 Python stops with exit code 3 and says why: Task
  Scheduler cannot run their paths.
- The notes at the top of `install-schedule.ps1` no longer say that the printed command
  gives the full path, which is not true for an installer made on another computer.

### Tests

- CI now also applies the Linux fix script for real on throwaway Ubuntu 22.04 and 24.04
  runners and scans again: every kernel, SSH and automatic-update fix must pass at once,
  and no control may get worse. Before, only the Windows and macOS fix scripts were
  applied in CI; the Linux one was checked and dry-run. If the script fails, CI shows its
  last lines.

### Check the download

The release files are built from the tagged commit by the release workflow on GitHub's
runners. In the folder with the downloaded files:

```bash
sha256sum -c --ignore-missing SHA256SUMS     # macOS: shasum -a 256 -c --ignore-missing SHA256SUMS
gh attestation verify deb_sec_audit-1.0.3-py3-none-any.whl --repo MHKDAMSARA/Deb-sec-audit-CLI-build
```

Installation and use, including Windows: see the
[README](https://github.com/MHKDAMSARA/Deb-sec-audit-CLI-build#installation).

## [1.0.2] - 2026-12-09

A bug-fix release. The problems were found by a code review of the 1.0.1 changes. A
security review of the same changes found no vulnerabilities.

### Fixed

- On Windows, `schedule` also stops with exit code 3 when the installer's full path
  contains `%NAME%`, such as a folder called `Backup %DATE%`. cmd replaces it with a
  variable even inside double quotes, so the printed command, pasted into cmd, could
  name a different script. A single `%`, as in `50% off`, is fine.
- `schedule --for windows` on Linux or macOS now checks the path it prints in the same
  way: `[`, `]`, `%NAME%` or a `"` in it stop it with exit code 3, because the printed
  command could run a different script on the Windows computer.
- `schedule --for windows`, run in a folder that has been deleted, stops with exit
  code 3 and a one-line message instead of a Python traceback.
- A printed `review` or `install` command that ends in a backslash shows it once; it
  was shown twice, which named a different file.
- The notes at the top of `remediate.ps1` and `install-schedule.ps1`, and the README,
  now say to go to the script's folder first (or to give its full path), because an
  elevated PowerShell opens in another folder.
- README: the exit-code table now says that a file path that names a folder is a usage
  error (exit code 2), and the scheduling section says that an elevated PowerShell may
  not see a mapped network drive.

### Check the download

The release files are built from the tagged commit by the release workflow on GitHub's
runners. In the folder with the downloaded files:

```bash
sha256sum -c --ignore-missing SHA256SUMS     # macOS: shasum -a 256 -c --ignore-missing SHA256SUMS
gh attestation verify deb_sec_audit-1.0.2-py3-none-any.whl --repo MHKDAMSARA/Deb-sec-audit-CLI-build
```

Installation and use, including Windows: see the
[README](https://github.com/MHKDAMSARA/Deb-sec-audit-CLI-build#installation).

## [1.0.1] - 2026-12-07

A bug-fix release. The problems were found by installing the 1.0.0 release files on
Windows 11 and on Ubuntu (WSL) as a user would, and running the documented commands.

### Fixed

- `schedule` no longer replaces an existing file. Like `init-policy`, it stops with
  exit code 3 and keeps the file; `--force` replaces it. An installer may have been
  reviewed or edited before it is run as root or SYSTEM, so it must not change
  silently. For `schedule` and `init-policy`, a symbolic link counts as an existing
  file even when the file it points to is missing, and a folder with the file's name
  is reported as a folder.
- The `review` and `install` commands that `schedule` prints, and the command that
  `init-policy` prints, now work when pasted. A path with spaces or other special
  characters is quoted for the shell. On Windows that is double quotes, which work in
  cmd and PowerShell; a `$`, a backtick or a curly double quote in the path also gets
  PowerShell's escape character, a backtick, so that command works in PowerShell only.
  On Windows the commands give the installer's full path, because `-Apply` runs in an
  elevated PowerShell, which opens in another folder. A path that starts with `-` or
  `+` is shown as `./-name` (`.\-name` on Windows), so that it is not read as an option. Each command stays
  on one line in a narrow terminal.
- On Windows, `schedule` stops with exit code 3 when the installer's full path
  contains `[` or `]`. Windows PowerShell reads them as wildcards in a script path, so
  the printed command could run a different script, such as one in `Project 2`
  instead of `Project [2024]`.
- On Linux and macOS, `schedule` shows `bash install-schedule.sh` for the dry-run, as
  the README does: the dry-run needs no root. Only `--apply` and `--remove` need
  `sudo`.
- `schedule` and `init-policy` exit with code 3 and a one-line message when the file
  cannot be written, instead of a Python traceback.
- `--help` no longer shows `<bool>` after every on/off option, as if it took a value.
  This came from typer 0.29, so the dependency is now `typer>=0.27.0,<0.29`. It also
  keeps out Pydantic, which typer 0.29 added as a requirement.
- `scan --help` on Windows no longer shows the defaults of `--proc-root` and
  `--sys-root` as `\proc` and `\sys`.
- The generated `install-schedule.sh` no longer indents some of its install steps.
- Text such as `:fire:` in a printed path or message now stays as it is; 1.0.0 turned
  it into an emoji.
- `python -m deb_sec_audit.cli` now has every command; `init-policy`, `monitor` and
  `schedule` were missing. The `deb-sec-audit` command and `python -m deb_sec_audit`
  were not affected.

### Documentation

- README, installation on Windows: the steps now activate the virtual environment,
  so that `deb-sec-audit` works as the Usage section shows. The README also says what
  to do in a new terminal and when PowerShell does not allow scripts.
- README: Windows PowerShell 5.1 converts the output of other programs when it
  redirects it: `deb-sec-audit scan > report.txt` saves broken table lines, and
  `--json > report.json` saves a UTF-16 file. The README now shows how to save
  reports there.
- README: the exit-code table now lists usage errors (exit code 2).
- README, installation on Windows: the hash check now stops with an error when the
  wheel file is missing. Before, it also printed every line of `SHA256SUMS`, which
  looked like a pass.

### Check the download

The release files are built from the tagged commit by the release workflow on GitHub's
runners. In the folder with the downloaded files:

```bash
sha256sum -c --ignore-missing SHA256SUMS     # macOS: shasum -a 256 -c --ignore-missing SHA256SUMS
gh attestation verify deb_sec_audit-1.0.1-py3-none-any.whl --repo MHKDAMSARA/Deb-sec-audit-CLI-build
```

Installation and use, including Windows: see the
[README](https://github.com/MHKDAMSARA/Deb-sec-audit-CLI-build#installation).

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
