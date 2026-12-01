# deb-sec-audit

[![CI](https://github.com/MHKDAMSARA/Deb-sec-audit-CLI-build/actions/workflows/ci.yml/badge.svg)](https://github.com/MHKDAMSARA/Deb-sec-audit-CLI-build/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.11%20%7C%203.12%20%7C%203.13-blue)
![Platforms](https://img.shields.io/badge/platform-Debian%2011%2F12%2F13%20%7C%20Ubuntu%2022.04%2F24.04%2F26.04-orange)
![Deterministic](https://img.shields.io/badge/AI%2FLLM-none%20%E2%80%94%20100%25%20rule--based-success)
![License](https://img.shields.io/badge/license-MIT-green)

**Deterministic Debian/Ubuntu security auditing, distro-aware CVE scanning, host risk
correlation and configuration drift detection, all in one small CLI.**

`deb-sec-audit` checks the host against CIS-derived kernel, SSH, firewall, SUID and
systemd controls. It also finds the advisories that affect your installed packages,
using the distro's own OSV ecosystem, and re-rates each one based on whether the
vulnerable service is actually reachable and sandboxed. Every result is rule-based and
reproducible: the same input always gives the same output.

---

## Why this exists

| Gap | What typical tools do | What `deb-sec-audit` does |
|-----|-----------------------|---------------------------|
| **Severity without context** | A HIGH CVE in a loopback-only, sandboxed daemon gets the same rating as one bound to `0.0.0.0` with no confinement. | It correlates CVEs with `ss` listening sockets and `systemd` sandboxing to compute an **effective risk**, with a written `context_note`. |
| **Upstream vs distro versions** | Generic scanners compare upstream versions and flag backported fixes as vulnerable. | It queries OSV with the exact ecosystem (`Ubuntu:24.04:LTS`, `Debian:12`) and the **source** package and version, so distro backports are accounted for. |
| **Point-in-time audits** | You run a report once, and then nobody notices when settings change. | It saves deterministic JSON baselines, and `diff` exits non-zero on drift (CI and cron friendly). |
| **Unsafe auto-fix** | Tools edit `/etc` in place during a scan. | A scan never changes the system. It generates a **dry-run-by-default** `remediate.sh` that backs up files first and validates `sshd -t` before reloading. |
| **Fragile in containers** | Tools crash when `systemctl`, `ss` or `sshd_config` is missing. | Every probe degrades to `SKIP`; the score only counts controls that were evaluated. |

## Architecture

```
                         ┌──────────────────────────────────────┐
                         │            cli.py (typer)            │
                         │ scan · diff · cache-stats · clear    │
                         └───────┬───────────────┬──────────────┘
                                 │               │
          ┌──────────────────────▼───┐   ┌───────▼─────────────────────────┐
          │      hardening.py        │   │        cve_scanner.py           │
          │ /proc/sys  sysctl (7)    │   │ /etc/os-release → ecosystem     │
          │ sshd_config + Include    │   │ dpkg-query → source pkg/version │
          │ ufw / nft                │   │ LocalOSVCache (SQLite, 24h TTL) │
          │ SUID/SGID allowlist      │   │ OSV /v1/querybatch (100/chunk)  │
          │ ss -tulnp                │   │ severity: distro > CVSS v3 >    │
          │ systemctl show (7 units) │   │           database_specific     │
          └────────────┬─────────────┘   └───────────────┬─────────────────┘
                       │  sockets + sandboxing           │ vulnerable packages
                       └──────────────┬──────────────────┘
                                      ▼
                         ┌────────────────────────────┐
                         │       correlator.py        │
                         │ exposure × sandbox → risk  │
                         └─────────────┬──────────────┘
                 ┌─────────────────────┼──────────────────────┐
                 ▼                     ▼                      ▼
       ┌──────────────────┐  ┌───────────────────┐  ┌────────────────────┐
       │    drift.py      │  │   remediate.py    │  │  rich tables/JSON  │
       │ sorted snapshots │  │ dry-run bash with │  │  --fail-on-critical│
       │ diff → exit 1    │  │ /var/backups/...  │  │                    │
       └──────────────────┘  └───────────────────┘  └────────────────────┘
```

## Installation

Requires Python 3.11+ on Debian 11/12/13 or Ubuntu 22.04/24.04/26.04 LTS.

```bash
git clone https://github.com/MHKDAMSARA/Deb-sec-audit-CLI-build.git
cd Deb-sec-audit-CLI-build
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"        # or: pip install .
deb-sec-audit --version
```

Runtime dependencies: `typer`, `rich`, `httpx`, and the standard library. There are no
AI or LLM libraries.

> **Tip:** Run as root (`sudo -E .venv/bin/deb-sec-audit scan`) for complete results.
> Without root, `ufw`/`nft` status and socket owner process names may be unreadable.
> Those checks are reported as `SKIP`, never as failures.

## Usage

### Full audit

```bash
deb-sec-audit scan                               # hardening + CVE + correlation
deb-sec-audit scan --skip-cve                    # hardening only (no network)
deb-sec-audit scan --offline                     # CVEs from local cache only, zero network calls
deb-sec-audit scan --json > report.json          # machine-readable report on stdout
deb-sec-audit scan --fail-on-critical            # exit 2 if any CRITICAL effective risk
deb-sec-audit scan --save-baseline baseline.json --remediate-out remediate.sh
```

### Drift detection

```bash
deb-sec-audit scan --save-baseline /var/lib/deb-sec-audit/baseline.json
# ... later ...
deb-sec-audit scan --save-baseline /tmp/current.json
deb-sec-audit diff /var/lib/deb-sec-audit/baseline.json /tmp/current.json
echo $?   # 0 = clean, 1 = drift detected, 3 = invalid input
```

`diff` reports changed sysctl, SSH and systemd controls (`regressed`, `improved` or
`changed`), newly opened and closed listening ports, newly introduced package
advisories, and patched advisories. It ignores timestamps and hostnames. A control
that is `SKIP` in either snapshot is not counted as drift.

### Cache management

```bash
deb-sec-audit cache-stats            # entries, fresh/stale counts, size, ecosystems
deb-sec-audit clear-cache
DEB_SEC_AUDIT_CACHE_DB=/srv/osv.db deb-sec-audit scan --offline   # or --cache-db PATH
```

The default cache lives at `~/.cache/deb-sec-audit/osv.db` (it respects
`XDG_CACHE_HOME`). Online scans refresh entries older than 24 hours. `--offline`
accepts stale entries and reports any package that was never cached.

### Remediation

```bash
deb-sec-audit scan --skip-cve --remediate-out remediate.sh
./remediate.sh               # DRY-RUN: prints every action, changes nothing
sudo ./remediate.sh --apply  # backs up to /var/backups/deb-sec-audit-<timestamp>/ first
```

The script is written with mode `0750` and does the following:

- writes sysctl fixes to `/etc/sysctl.d/99-deb-sec-audit.conf` and runs `sysctl --system`
- writes SSH fixes to `/etc/ssh/sshd_config.d/00-deb-sec-audit.conf` when the main
  config `Include`s that directory; otherwise it prepends them to `sshd_config`
- runs `sshd -t`, and **restores the backup automatically** if validation fails
- leaves firewall, SUID and systemd findings as commented manual-review guidance

## Checks performed

| Area | Controls |
|------|----------|
| Kernel (`/proc/sys`) | `kernel.randomize_va_space=2`, `kernel.yama.ptrace_scope>=1`, `net.ipv4.ip_forward=0`, `net.ipv4.conf.all.accept_redirects=0`, `net.ipv4.tcp_syncookies=1`, `net.ipv4.conf.all.rp_filter=1`, `fs.suid_dumpable=0` |
| SSH (`sshd_config` + `Include`d drop-ins) | `PermitRootLogin no`, `PasswordAuthentication no`, `X11Forwarding no`, `PermitEmptyPasswords no`, `MaxAuthTries <= 4`, `ClientAliveInterval > 0`. Uses OpenSSH semantics: first value wins, `Match` blocks are excluded from global settings, and compiled-in defaults apply when a keyword is absent. |
| Firewall | `ufw status` is active, or `nft list ruleset` has an `input`/`prerouting` hook |
| Privilege surface | SUID/SGID regular files in `/usr/bin`, `/usr/sbin`, `/bin`, `/sbin` that are not on the stock-distro allowlist |
| Network | `ss -tulnp`: protocol, bind address and port, owning process and PID, and public vs loopback exposure |
| systemd | `NoNewPrivileges`, `ProtectSystem`, `ProtectHome`, `PrivateTmp` for active `ssh`, `nginx`, `apache2`, `postgresql`, `mysql`, `docker` and `redis-server` units |

**Score** = passed ÷ (passed + failed) × 100. Skipped controls are excluded.

## Effective-risk rules

| Exposure | Sandboxed (`NoNewPrivileges=yes` + `ProtectSystem=strict\|full`) | Effective risk |
|----------|-------------------------------|----------------|
| Non-loopback (`0.0.0.0`, `::`, LAN IP) | no / unknown | **CRITICAL** |
| Non-loopback | yes | advisory severity **+1 tier** |
| Loopback only (`127.0.0.0/8`, `::1`) | yes | **LOW** |
| Loopback only | no / unknown | advisory severity |
| No attributed socket | n/a | advisory severity |

Advisory severity is chosen in this order: the distro rating (Ubuntu priority or Debian
urgency), then the CVSS v3 base score (computed locally from the vector), then
`database_specific.severity`. If none is present, notices such as `USN-*` inherit the
highest severity of sibling advisories that share a CVE ID. `UNKNOWN` is rated as
`MEDIUM`.

## Sample output

```text
╭──────────────────────────────── deb-sec-audit 0.1.0 ─────────────────────────────────╮
│ Host: web-01.example    OS: Ubuntu 24.04.1 LTS    Ecosystem: Ubuntu:24.04:LTS        │
│ CIS hardening score: 72.7%  (16 pass / 6 fail / 0 skipped)                           │
│ Packages: 612  Vulnerable: 41  Advisories: 188 (C:0 H:9 M:121 L:52 ?:6)  Cache: 0/377│
╰──────────────────────────────────────────────────────────────────────────────────────╯
                               Hardening controls
┏━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ Status ┃ Control                            ┃ Expected     ┃ Actual                 ┃
┡━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━┩
│ FAIL   │ ssh.PasswordAuthentication         │ no           │ yes (default)          │
│ FAIL   │ ssh.MaxAuthTries                   │ <= 4         │ 6 (default)            │
│ FAIL   │ sysctl.net.ipv4.conf.all.rp_filter │ 1            │ 2                      │
│ FAIL   │ systemd.ssh.service.ProtectSystem  │ strict|full  │ no                     │
│ PASS   │ firewall.active                    │ active       │ ufw: active            │
│ ...    │                                    │              │                        │
└────────┴────────────────────────────────────┴──────────────┴────────────────────────┘
                          Correlated host risk (top 25)
┏━━━━━━━━━━┳━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ Risk     ┃ Advisory ┃ Package                 ┃ Exposure ┃ Context                   ┃
┡━━━━━━━━━━╇━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━┩
│ CRITICAL │ MEDIUM   │ openssh-server 1:9.6p1… │ public   │ Listens on a non-loopback │
│          │          │                         │          │ interface and unit is NOT │
│          │          │                         │          │ sandboxed. Escalated to   │
│          │          │                         │          │ CRITICAL from MEDIUM.     │
│ HIGH     │ MEDIUM   │ nginx 1.24.0-2ubuntu7   │ public   │ ... sandboxed ...         │
│          │          │                         │          │ Escalated one tier.       │
│ LOW      │ HIGH     │ redis-server 5:7.0.15…  │ loopback │ Bound to loopback only    │
│          │          │                         │          │ inside a sandboxed unit;  │
│          │          │                         │          │ Downgraded to LOW.        │
└──────────┴──────────┴─────────────────────────┴──────────┴───────────────────────────┘
Effective risk: CRITICAL=1  HIGH=10  MEDIUM=118  LOW=12
```

```text
$ deb-sec-audit diff baseline.json current.json
Drift detected.
Hardening score: 86.4 -> 77.3
                      Control changes
┏━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━┳━━━━━━━━━━┓
┃ Kind      ┃ Control                    ┃ Before   ┃ After    ┃
┡━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━╇━━━━━━━━━━┩
│ regressed │ sysctl.net.ipv4.ip_forward │ PASS (0) │ FAIL (1) │
└───────────┴────────────────────────────┴──────────┴──────────┘
+ port opened  tcp/0.0.0.0:8080  (python3)
- patched      libssl3 UBUNTU-CVE-2024-0001 (HIGH)
```

## Exit codes

| Command | Code | Meaning |
|---------|------|---------|
| `scan` | 0 | completed |
| `scan --fail-on-critical` | 2 | at least one CRITICAL effective risk |
| `diff` | 0 / 1 / 3 | clean / drift detected / unreadable or invalid snapshot |

## Development

```bash
pip install -e ".[dev]"
ruff check . && ruff format --check .
pytest -v
```

Tests use only synthetic fixtures: fake `/proc/sys` trees, `sshd_config` files,
`os-release` files, `ss` and `systemctl` output, mocked OSV HTTP transports, and
temporary SQLite caches. They run on Linux, macOS and Windows; POSIX-only SUID tests
are skipped automatically elsewhere.

## Limitations

- Package-to-service attribution uses a fixed mapping for the seven monitored units,
  plus process-name matching. Vulnerable shared libraries (for example `libssl3`) are
  rated by advisory severity, not by every daemon that links them.
- On Ubuntu, PostgreSQL clusters run as `postgresql@<ver>-<cluster>.service`. The
  `postgresql.service` wrapper is what gets inspected for sandboxing.
- OSV coverage and severity data depend on what Debian and Ubuntu publish.

## License

MIT
