"""Installers that run ``deb-sec-audit monitor`` every day (``deb-sec-audit schedule``).

Like the remediation scripts, every installer is **dry-run by default**: it prints what
it would install. ``--apply`` (``-Apply`` on Windows) installs it as root or
Administrator, and ``--remove`` (``-Remove``) uninstalls it and keeps the reports.

* **Linux:** a systemd service and timer (``deb-sec-audit-monitor.timer``).
* **macOS:** a launchd daemon in ``/Library/LaunchDaemons``.
* **Windows:** a Task Scheduler task that runs as SYSTEM.

The job runs as root or SYSTEM, because several controls need it (BitLocker detail,
``sshd -T``, every socket owner).
"""

from __future__ import annotations

import re
import shlex
from collections.abc import Sequence
from xml.sax.saxutils import escape as xml_escape

from deb_sec_audit import __version__
from deb_sec_audit.remediate_windows import PROTECT_FOLDER

UNIT = "deb-sec-audit-monitor"
LAUNCHD_LABEL = "io.github.mhkdamsara.deb-sec-audit.monitor"
TASK_NAME = "deb-sec-audit daily scan"
DOCS = "https://github.com/MHKDAMSARA/Deb-sec-audit-CLI-build#scheduled-scans"
#: Where each OS keeps the monitor's reports when no ``--state-dir`` is given.
DEFAULT_STATE_DIR = {
    "linux": "/var/lib/deb-sec-audit",
    "darwin": "/Library/Application Support/deb-sec-audit",
    "windows": r"C:\ProgramData\deb-sec-audit\monitor",
}
SCRIPT_NAME = {
    "linux": "install-schedule.sh",
    "darwin": "install-schedule.sh",
    "windows": "install-schedule.ps1",
}
_TIME = re.compile(r"^([01]?\d|2[0-3]):([0-5]\d)$")


class ScheduleError(ValueError):
    pass


def parse_time(text: str) -> tuple[int, int]:
    """``"03:00"`` -> ``(3, 0)``; 24-hour clock, local time of the computer."""
    match = _TIME.match(text.strip())
    if match is None:
        raise ScheduleError(f"--time must be HH:MM on a 24-hour clock, not {text!r}")
    return int(match.group(1)), int(match.group(2))


def monitor_command(
    program: Sequence[str], state_dir: str, policy: str | None = None, extra: Sequence[str] = ()
) -> list[str]:
    """The argv the scheduled job runs."""
    argv = [*program, "monitor", "--state-dir", state_dir]
    if policy:
        argv += ["--policy", policy]
    return [*argv, *extra]


# --------------------------------------------------------------------------------------
# Linux: systemd
# --------------------------------------------------------------------------------------


def _systemd_quote(arg: str) -> str:
    """Quote one ExecStart argument (systemd unescapes C-style, and ``%`` is special)."""
    escaped = arg.replace("\\", "\\\\").replace('"', '\\"').replace("%", "%%")
    return f'"{escaped}"'


def linux_script(argv: Sequence[str], hour: int, minute: int, state_dir: str) -> str:
    exec_start = " ".join(_systemd_quote(a) for a in argv)
    service = f"""[Unit]
Description=deb-sec-audit daily security scan
Documentation={DOCS}
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
ExecStart={exec_start}
Nice=10
IOSchedulingClass=idle
"""
    timer = f"""[Unit]
Description=Run the deb-sec-audit security scan every day

[Timer]
OnCalendar=*-*-* {hour:02d}:{minute:02d}:00
RandomizedDelaySec=15min
Persistent=true

[Install]
WantedBy=timers.target
"""
    return _BASH_TEMPLATE.format(
        version=__version__,
        title="systemd timer",
        when=f"every day at {hour:02d}:{minute:02d}",
        state_dir=shlex.quote(state_dir),
        files=f'SERVICE_FILE="/etc/systemd/system/{UNIT}.service"\n'
        f'TIMER_FILE="/etc/systemd/system/{UNIT}.timer"',
        bodies=_heredoc("SERVICE_TEXT", service)
        + _heredoc("TIMER_TEXT", timer)
        + _heredoc("CRON_LINE", f"{minute} {hour} * * * {_shell_join(argv)}\n"),
        dry_run='show "$SERVICE_FILE" "$SERVICE_TEXT"\n    show "$TIMER_FILE" "$TIMER_TEXT"\n'
        f'    log "would run: systemctl daemon-reload && systemctl enable --now {UNIT}.timer"',
        require="command -v systemctl >/dev/null 2>&1 || "
        'die "systemd not found: add this line to root\'s crontab instead: $CRON_LINE"',
        install='printf \'%s\' "$SERVICE_TEXT" > "$SERVICE_FILE"\n'  # top level: no indent
        'printf \'%s\' "$TIMER_TEXT" > "$TIMER_FILE"\n'
        'chmod 0644 "$SERVICE_FILE" "$TIMER_FILE"\n'
        "systemctl daemon-reload\n"
        f"systemctl enable --now {UNIT}.timer\n"
        f'log "installed: systemctl list-timers {UNIT}.timer shows the next run"',
        remove=f"systemctl disable --now {UNIT}.timer 2>/dev/null || true\n"
        '    rm -f "$SERVICE_FILE" "$TIMER_FILE"\n'
        "    systemctl daemon-reload",
    )


# --------------------------------------------------------------------------------------
# macOS: launchd
# --------------------------------------------------------------------------------------


def macos_script(argv: Sequence[str], hour: int, minute: int, state_dir: str) -> str:
    arguments = "\n".join(f"        <string>{xml_escape(a)}</string>" for a in argv)
    log_path = xml_escape(f"{state_dir.rstrip('/')}/launchd.log")
    plist = f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{LAUNCHD_LABEL}</string>
    <key>ProgramArguments</key>
    <array>
{arguments}
    </array>
    <key>StartCalendarInterval</key>
    <dict>
        <key>Hour</key>
        <integer>{hour}</integer>
        <key>Minute</key>
        <integer>{minute}</integer>
    </dict>
    <key>StandardOutPath</key>
    <string>{log_path}</string>
    <key>StandardErrorPath</key>
    <string>{log_path}</string>
    <key>LowPriorityIO</key>
    <true/>
</dict>
</plist>
"""
    return _BASH_TEMPLATE.format(
        version=__version__,
        title="launchd daemon",
        when=f"every day at {hour:02d}:{minute:02d}",
        state_dir=shlex.quote(state_dir),
        files=f'PLIST_FILE="/Library/LaunchDaemons/{LAUNCHD_LABEL}.plist"',
        bodies=_heredoc("PLIST_TEXT", plist),
        dry_run='show "$PLIST_FILE" "$PLIST_TEXT"\n'
        '    log "would run: launchctl bootstrap system $PLIST_FILE"',
        require='command -v launchctl >/dev/null 2>&1 || die "launchctl not found: this '
        'installer is for macOS"',
        install=f"launchctl bootout system/{LAUNCHD_LABEL} 2>/dev/null || true\n"
        'printf \'%s\' "$PLIST_TEXT" > "$PLIST_FILE"\n'
        'chown root:wheel "$PLIST_FILE"\n'
        'chmod 0644 "$PLIST_FILE"\n'
        'launchctl bootstrap system "$PLIST_FILE"\n'
        f'log "installed: launchctl print system/{LAUNCHD_LABEL} shows the job"',
        remove=f"launchctl bootout system/{LAUNCHD_LABEL} 2>/dev/null || true\n"
        '    rm -f "$PLIST_FILE"',
    )


def _heredoc(name: str, text: str) -> str:
    """Assign ``text`` to a bash variable verbatim (bash 3.2 safe: no ``$(cat <<...)``)."""
    return f"IFS= read -r -d '' {name} <<'TEXT_EOF' || true\n{text}TEXT_EOF\n"


def _shell_join(argv: Sequence[str]) -> str:
    return " ".join(shlex.quote(a) for a in argv)


_BASH_TEMPLATE = """#!/usr/bin/env bash
# ------------------------------------------------------------------------------
# install-schedule.sh - generated by deb-sec-audit {version}
#
# Runs `deb-sec-audit monitor` {when} as a {title}.
# SAFE BY DEFAULT: without options this script only prints what it would install.
#
#     sudo bash install-schedule.sh --apply     # install
#     sudo bash install-schedule.sh --remove    # uninstall (reports are kept)
# ------------------------------------------------------------------------------
set -euo pipefail

MODE=dry-run
case "${{1:-}}" in
    --apply) MODE=apply ;;
    --remove) MODE=remove ;;
    "") ;;
    *) echo "usage: $0 [--apply|--remove]" >&2; exit 2 ;;
esac

STATE_DIR={state_dir}
{files}

log() {{ printf '[deb-sec-audit] %s\\n' "$*"; }}
die() {{ log "ERROR: $*" >&2; exit 1; }}
show() {{
    log "would write $1:"
    printf '%s\\n' "$2" | sed 's/^/    | /'
}}

{bodies}

if [[ "$MODE" == "dry-run" ]]; then
    log "DRY-RUN mode (pass --apply to install, --remove to uninstall)"
    log "would create the state directory $STATE_DIR (mode 0750)"
    {dry_run}
    exit 0
fi

[[ "${{EUID}}" -eq 0 ]] || die "run as root (sudo)"
{require}

if [[ "$MODE" == "remove" ]]; then
    {remove}
    log "removed; reports in $STATE_DIR were kept"
    exit 0
fi

mkdir -p "$STATE_DIR"
chmod 0750 "$STATE_DIR"
{install}
"""


# --------------------------------------------------------------------------------------
# Windows: Task Scheduler
# --------------------------------------------------------------------------------------


def _ps(text: str) -> str:
    return "'" + text.replace("'", "''") + "'"


def _windows_arguments(args: Sequence[str]) -> str:
    """One command-line string (Windows quoting rules) for ``New-ScheduledTaskAction``."""
    out = []
    for arg in args:
        if arg and not re.search(r'[\s"]', arg):
            out.append(arg)
            continue
        escaped = re.sub(r'(\\*)"', lambda m: m.group(1) * 2 + '\\"', arg)
        escaped = re.sub(r"(\\+)$", lambda m: m.group(1) * 2, escaped)
        out.append(f'"{escaped}"')
    return " ".join(out)


def windows_script(argv: Sequence[str], hour: int, minute: int, state_dir: str) -> str:
    execute, arguments = argv[0], _windows_arguments(argv[1:])
    return f"""#Requires -Version 5.1
<#
    install-schedule.ps1 - generated by deb-sec-audit {__version__}

    Runs `deb-sec-audit monitor` every day at {hour:02d}:{minute:02d} as SYSTEM (Task Scheduler).
    SAFE BY DEFAULT: without options this script only prints what it would install.
    Run it with -Apply or -Remove from an elevated PowerShell. That opens in another
    folder, so first go to the folder of this script (cd), or give its full path after
    -File, as the command that deb-sec-audit printed does:

        powershell -NoProfile -ExecutionPolicy Bypass -File .\\install-schedule.ps1 -Apply
        powershell -NoProfile -ExecutionPolicy Bypass -File .\\install-schedule.ps1 -Remove
#>
[CmdletBinding()]
param([switch]$Apply, [switch]$Remove)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$TaskName = {_ps(TASK_NAME)}
$Execute = {_ps(execute)}
$Arguments = {_ps(arguments)}
$StateDir = {_ps(state_dir)}
$At = '{hour:02d}:{minute:02d}'

function Write-Log([string]$Message) {{ Write-Host ('[deb-sec-audit] ' + $Message) }}
{PROTECT_FOLDER.rstrip()}

if (-not $Apply -and -not $Remove) {{
    Write-Log 'DRY-RUN mode (pass -Apply to install, -Remove to uninstall)'
    Write-Log ('would create the state directory ' + $StateDir + ' (for administrators only)')
    Write-Log ('would register the task "' + $TaskName + '": daily at ' + $At + ' as SYSTEM')
    Write-Log ('    program:   ' + $Execute)
    Write-Log ('    arguments: ' + $Arguments)
    exit 0
}}

$onWindows = [Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT
if (-not $onWindows) {{ Write-Log 'ERROR: this installer is for Windows'; exit 1 }}
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {{
    Write-Log 'ERROR: run from an elevated PowerShell (Run as administrator)'
    exit 1
}}

if ($Remove) {{
    if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {{
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
    }}
    Write-Log ('removed; reports in ' + $StateDir + ' were kept')
    exit 0
}}

# Reports list this computer's weaknesses, and SYSTEM writes and deletes files there.
$Parent = Split-Path -Parent $StateDir
if ($Parent -and (Split-Path -Leaf $Parent) -eq 'deb-sec-audit') {{ Protect-Folder $Parent }}
Protect-Folder $StateDir
Protect-Folder (Join-Path $StateDir 'reports')
$action = New-ScheduledTaskAction -Execute $Execute -Argument $Arguments
$trigger = New-ScheduledTaskTrigger -Daily -At $At
$taskPrincipal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount `
    -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -MultipleInstances IgnoreNew `
    -ExecutionTimeLimit (New-TimeSpan -Hours 1)
Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger `
    -Principal $taskPrincipal -Settings $settings -Force `
    -Description 'deb-sec-audit security scan' | Out-Null
Write-Log ('installed: Get-ScheduledTask -TaskName "' + $TaskName + '" shows the task')
"""


def generate(system: str, argv: Sequence[str], at: str, state_dir: str) -> tuple[str, str]:
    """``(suggested file name, script)`` for ``system`` (linux, darwin, windows)."""
    hour, minute = parse_time(at)
    builders = {"linux": linux_script, "darwin": macos_script, "windows": windows_script}
    if system not in builders:
        raise ScheduleError(f"scheduling is supported on Linux, macOS and Windows, not {system}")
    return SCRIPT_NAME[system], builders[system](argv, hour, minute, state_dir)
