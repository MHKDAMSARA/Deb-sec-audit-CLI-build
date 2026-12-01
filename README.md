# deb-sec-audit

[![CI](https://github.com/MHKDAMSARA/Deb-sec-audit-CLI-build/actions/workflows/ci.yml/badge.svg)](https://github.com/MHKDAMSARA/Deb-sec-audit-CLI-build/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.11%20%7C%203.12%20%7C%203.13%20%7C%203.14-blue)
![Platforms](https://img.shields.io/badge/platform-Debian%2011%2F12%2F13%20%7C%20Ubuntu%2022.04%2F24.04%2F26.04-orange)
![SARIF](https://img.shields.io/badge/SARIF-v2.1.0-informational)
![Deterministic](https://img.shields.io/badge/AI%2FLLM-none%20%E2%80%94%20100%25%20rule--based-success)
![License](https://img.shields.io/badge/license-MIT-green)

**Deterministic Debian/Ubuntu security auditing, distro-aware CVE scanning, host risk
correlation and configuration drift detection, all in one small CLI.**

`deb-sec-audit` checks a host against CIS-derived controls:

- kernel `sysctl` settings
- the OpenSSH daemon, including `Include` drop-ins and `sshd -T`
- the firewall and SUID/SGID binaries
- AppArmor
- unattended security upgrades
- `/tmp` and `/dev/shm` mount options
- `systemd` sandboxing

It also finds the OSV advisories that affect your installed packages, resolved through
their Debian/Ubuntu **source** packages, and scores each one by how reachable and
confined it really is: `R_eff = min(10, S_base × W_net × W_sand × W_kern)`. Results go
to the terminal, JSON, drift baselines, a dry-run remediation script, or **SARIF v2.1.0**
for GitHub Code Scanning.

There is no AI and no heuristics: the same input always produces the same output.

---

## Why this exists

| Gap | What typical tools do | What `deb-sec-audit` does |
|-----|-----------------------|---------------------------|
| **Severity without context** | A HIGH CVE in a loopback-only, sandboxed daemon gets the same rating as one bound to `0.0.0.0` with no confinement. | It correlates CVEs with `ss` sockets, `systemd` sandboxing and kernel posture to produce a policy **tier** and a numeric **R_eff** score, with the full arithmetic in every finding. |
| **Upstream vs distro versions** | Generic scanners compare upstream versions and flag backported fixes as vulnerable. | It queries OSV with the exact ecosystem (`Ubuntu:24.04:LTS`, `Debian:12`) and the **source** package and version. Every binary built from that source gets the advisories, de-duplicated per package. |
| **Config precedence surprises** | Tools grep `sshd_config` and miss the cloud-init drop-in that re-enables password logins. | It follows OpenSSH **first-match-wins** across `Include`d files (or uses `sshd -T` when run as root) and reports the `file:line` that set each value. |
| **Point-in-time audits** | You run a report once, and then nobody notices when settings change. | It saves deterministic JSON baselines, and `diff` exits non-zero on drift (CI and cron friendly). |
| **No CI integration** | Results stay in a terminal. | `--sarif-out` writes schema-valid SARIF v2.1.0 that GitHub Code Scanning can ingest. |
| **Unsafe auto-fix** | Tools edit `/etc` in place during a scan. | A scan never changes the system. It writes a **dry-run-by-default** `remediate.sh` that backs files up first and validates `sshd -t` before reloading. |
| **Fragile in containers** | Tools crash when `systemctl`, `ss`, `sshd` or `/sys` is missing. | Every probe degrades to `SKIP`; the score only counts controls that were evaluated. |

## Architecture

```
                        ┌───────────────────────────────────────────┐
                        │              cli.py (typer)               │
                        │  scan · diff · cache-stats · clear-cache  │
                        └──────┬─────────────────────────┬──────────┘
                               │                         │
        ┌──────────────────────▼──────────┐   ┌──────────▼───────────────────────┐
        │          hardening.py           │   │          cve_scanner.py          │
        │ /proc/sys sysctl (7)            │   │ /etc/os-release → OSV ecosystem  │
        │ sshd: Include, first-match,     │   │ dpkg-query → source pkg/version  │
        │       sshd -T, file:line        │   │   (binary fallback, binNMU-safe) │
        │ ufw / nft · SUID allowlist      │   │ LocalOSVCache (SQLite, 24h TTL)  │
        │ AppArmor (/sys, aa-status)      │   │ OSV /v1/querybatch (100/chunk)   │
        │ APT periodic (last-value-wins)  │   │ severity: distro > CVSS v3 > db  │
        │ /proc/mounts nodev/nosuid/noexec│   │ base score: CVSS or band midpoint│
        │ ss -tulnp · systemctl show      │   └──────────┬───────────────────────┘
        └──────────────┬──────────────────┘              │ vulnerable packages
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

Requires Python 3.11+ on Debian 11/12/13 or Ubuntu 22.04/24.04/26.04 LTS.

```bash
git clone https://github.com/MHKDAMSARA/Deb-sec-audit-CLI-build.git
cd Deb-sec-audit-CLI-build
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"        # or: pip install .   /   make install
deb-sec-audit --version
```

The runtime dependencies are `typer`, `rich` and `httpx`, plus the standard library.
There are no AI or LLM libraries.

> **Tip:** Run as root (`sudo -E .venv/bin/deb-sec-audit scan`) for complete results.
> Without root, `sshd -T`, AppArmor profile lists, `ufw`/`nft` status and socket owner
> names may be unreadable. Those checks fall back (for example, static
> `sshd_config` parsing) or report `SKIP`, never a false failure.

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
for sysctl and mount checks) and `--sys-root PATH` (alternate `/sys` for AppArmor).

### Drift detection

```bash
deb-sec-audit scan --save-baseline /var/lib/deb-sec-audit/baseline.json
# ... later ...
deb-sec-audit scan --save-baseline /tmp/current.json
deb-sec-audit diff /var/lib/deb-sec-audit/baseline.json /tmp/current.json
echo $?   # 0 = clean, 1 = drift detected, 3 = invalid input
```

`diff` reports:

- changed sysctl, SSH, AppArmor, APT, mount and systemd controls (`regressed`,
  `improved` or `changed`)
- newly opened and closed listening ports
- newly introduced and patched package advisories

It ignores timestamps and hostnames. A control that is `SKIP` in either snapshot is not
counted as drift.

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
to one repository.

### Cache management

```bash
deb-sec-audit cache-stats            # entries, fresh/stale counts, schema, size, ecosystems
deb-sec-audit clear-cache
DEB_SEC_AUDIT_CACHE_DB=/srv/osv.db deb-sec-audit scan --offline   # or --cache-db PATH
```

The default cache lives at `~/.cache/deb-sec-audit/osv.db` (it respects
`XDG_CACHE_HOME`). Online scans refresh entries older than 24 hours. `--offline`
accepts stale entries and reports any source package that was never cached.

The cache stores trimmed raw OSV records and normalises them on read, so future scoring
changes never need a refetch. A v0.1 cache is migrated automatically: its advisory
details are refetched by the next online scan.

### Remediation

```bash
deb-sec-audit scan --skip-cve --remediate-out remediate.sh
./remediate.sh               # DRY-RUN: prints every action, changes nothing
sudo ./remediate.sh --apply  # backs up to /var/backups/deb-sec-audit-<timestamp>/ first
```

The script is written with mode `0750` and does the following:

- writes sysctl fixes to `/etc/sysctl.d/99-deb-sec-audit.conf` and runs `sysctl --system`
- writes SSH fixes to `/etc/ssh/sshd_config.d/00-deb-sec-audit.conf` (read first, so its
  values win), or prepends them to `sshd_config` when there is no `Include`
- runs `sshd -t`, and **restores the backup automatically** if validation fails
- installs `unattended-upgrades` if it is missing and writes
  `/etc/apt/apt.conf.d/99zz-deb-sec-audit-auto-upgrades`, which sorts last, so its values
  win (APT keeps the last value it reads)
- leaves AppArmor, mount, firewall, SUID and systemd findings as commented
  manual-review guidance

## Checks performed

| Area | Controls |
|------|----------|
| Kernel (`/proc/sys`) | `kernel.randomize_va_space=2`, `kernel.yama.ptrace_scope>=1`, `net.ipv4.ip_forward=0`, `net.ipv4.conf.all.accept_redirects=0`, `net.ipv4.tcp_syncookies=1`, `net.ipv4.conf.all.rp_filter=1`, `fs.suid_dumpable=0` |
| SSH | `PermitRootLogin no`, `PasswordAuthentication no`, `X11Forwarding no`, `PermitEmptyPasswords no`, `MaxAuthTries <= 4`, `ClientAliveInterval > 0`. See [SSH precedence](#ssh-precedence) for how values are resolved. |
| Firewall | `ufw status` is active, or `nft list ruleset` has an `input`/`prerouting` hook |
| Privilege surface | SUID/SGID regular files in `/usr/bin`, `/usr/sbin`, `/bin`, `/sbin` that are not on the stock-distro allowlist |
| AppArmor | `apparmor.enabled`: the LSM is enabled (`/sys/module/apparmor/parameters/enabled`). `apparmor.enforce`: at least one profile in enforce mode and none in complain mode (`/sys/kernel/security/apparmor/profiles`, else `aa-status --json`). |
| Automatic updates | `APT::Periodic::Update-Package-Lists "1"` and `APT::Periodic::Unattended-Upgrade "1"`, evaluated across `apt.conf.d` with APT's **last-value-wins** rule (via `apt-config dump` when available), and the `unattended-upgrades` package must be installed |
| Mounts (`/proc/mounts`) | `/tmp` and `/dev/shm` are separate mounts with `nodev`, `nosuid` and `noexec` |
| Network | `ss -tulnp`: protocol, bind address and port, owning process and PID, and public vs loopback exposure |
| systemd | `NoNewPrivileges`, `ProtectSystem`, `ProtectHome`, `PrivateTmp` for active `ssh`, `nginx`, `apache2`, `postgresql`, `mysql`, `docker` and `redis-server` units. Each unit is classed `strict`, `partial` or `none`. |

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

`dpkg-query -W -f='${Package}\t${Version}\t${source:Package}\t${source:Version}\t${Status}\n'`
lists every installed package. Rows with `install ok installed` or `hold ok installed`
are kept; held packages are the ones most likely to miss security updates.

Debian and Ubuntu publish advisories against source packages. So OSV is queried once per
unique source name and version (for example, `openssl 3.0.2-0ubuntu1.15` covers both
`libssl3` and `openssl`). It falls back to the binary name and version only when dpkg
reports no source. binNMU binaries (`1.2-3+b1`) are matched through their source
version (`1.2-3`). Advisories are de-duplicated per binary package. A severity-less
notice (`USN-*`, `DSA-*`) inherits the rating of the sibling advisory that shares its
CVE.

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
╭─────────────────────────────────── deb-sec-audit 0.2.0 ───────────────────────────────────╮
│ Host: web-01.example    OS: Ubuntu 24.04.1 LTS    Ecosystem: Ubuntu:24.04:LTS             │
│ CIS hardening score: 64.3%  (18 pass / 10 fail / 1 skipped)  Kernel CIS: 57% (W_kern 0.979)│
│ Packages: 612 (612 source-resolved, 0 binary fallback)  Vulnerable: 41  Advisories: 188   │
│ (C:0 H:9 M:121 L:52 ?:6)  Unique CVEs: 97  Cache: 0 hit / 377 miss                         │
╰───────────────────────────────────────────────────────────────────────────────────────────╯
                                   Hardening controls
┏━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━┳━━━━━━━━━━┳━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ Status ┃ Control                    ┃ Sev  ┃ Expected ┃ Actual  ┃ Evidence                    ┃
┡━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━╇━━━━━━━━━━╇━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┩
│ FAIL   │ apt.unattended-upgrade     │ HIGH │ 1        │ 0       │ apt-config dump; set at     │
│        │                            │      │          │         │ /etc/apt/apt.conf.d/99-     │
│        │                            │      │          │         │ local:1                     │
│ FAIL   │ mount./tmp.noexec          │ MEDI │ set      │ missing │ /proc/mounts:24: tmpfs /tmp │
│ FAIL   │ ssh.PasswordAuthentication │ HIGH │ no       │ yes     │ sshd -T (effective); set at │
│        │                            │      │          │         │ /etc/ssh/sshd_config.d/50-  │
│        │                            │      │          │         │ cloud-init.conf:1           │
│ PASS   │ apparmor.enforce           │ MEDI │ >= 1 ... │ 0 in    │ 98 enforce / 0 complain / 6 │
│        │                            │      │          │ complain│ other (aa-status --json)    │
│ ...    │                            │      │          │         │                             │
└────────┴────────────────────────────┴──────┴──────────┴─────────┴─────────────────────────────┘
                              Correlated host risk (top 25)
┏━━━━━━━━━━┳━━━━━━━┳━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━┳━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━┓
┃ Risk     ┃ R_eff ┃ Base ┃ Package              ┃ Exposure ┃ Sandbox ┃ Context               ┃
┡━━━━━━━━━━╇━━━━━━━╇━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━╇━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━┩
│ CRITICAL │ 8.7   │ 5.5  │ openssh-server 1:9.6…│ public   │ none    │ ... R_eff 8.7 = 5.5   │
│          │       │      │                      │          │         │ x 1.30 x 1.25 x 0.979 │
│ HIGH     │ 7.8   │ 8.0  │ libssl3 3.0.13-0ubu… │ none     │ n/a     │ No listening socket   │
│ HIGH     │ 4.9   │ 5.5  │ nginx-core 1.24.0-2… │ public   │ strict  │ Escalated one tier... │
│ LOW      │ 2.7   │ 8.0  │ redis-server 5:7.0.… │ loopback │ strict  │ Downgraded to LOW...  │
└──────────┴───────┴──────┴──────────────────────┴──────────┴─────────┴───────────────────────┘
Effective risk: CRITICAL=1  HIGH=10  MEDIUM=118  LOW=12   max R_eff: 8.7
```

## Vulnerable test lab

The `examples/` directory has a reproducible, **intentionally insecure** Ubuntu 22.04
lab:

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
| `make clean` | remove build, cache and lab artefacts |

## Exit codes

| Command | Code | Meaning |
|---------|------|---------|
| `scan` | 0 | completed |
| `scan --fail-on-critical` | 2 | at least one CRITICAL effective risk |
| `diff` | 0 / 1 / 3 | clean / drift detected / unreadable or invalid snapshot |

## Development

```bash
make install
make lint
make test
```

The tests use only synthetic fixtures:

- fake `/proc`, `/sys`, `sshd_config` and `apt.conf.d` trees, `os-release` files, and
  `ss`, `systemctl`, `sshd -T` and `apt-config` output
- mocked OSV HTTP transports and temporary SQLite caches
- the lab fixtures themselves

They run on Linux, macOS and Windows; POSIX-only SUID tests are skipped elsewhere. CI
also validates the SARIF output against the official OASIS SARIF 2.1.0 schema and runs
the Docker lab.

## Limitations

- Package-to-service attribution uses a fixed mapping for the seven monitored units,
  plus process-name matching. Vulnerable shared libraries (for example `libssl3`) are
  rated as local/IPC, not by every daemon that links them.
- On Ubuntu, PostgreSQL clusters run as `postgresql@<ver>-<cluster>.service`. The
  `postgresql.service` wrapper is what gets inspected for sandboxing.
- APT configuration is parsed statically when `apt-config` is unavailable. `#include`
  and `#clear` directives are not evaluated in that fallback.
- OSV coverage and severity data depend on what Debian and Ubuntu publish.

## License

MIT
