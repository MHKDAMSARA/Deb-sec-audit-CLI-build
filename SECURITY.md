# Security policy

`deb-sec-audit` runs with high privileges on the machines it audits, so its own
security matters. Thank you for reporting problems responsibly.

## Supported versions

| Version | Security fixes |
|---------|----------------|
| 1.0.x (latest) | yes |
| < 1.0 | no: please upgrade |

## Reporting a vulnerability

**Please do not open a public issue for a security problem.**

- **Preferred:** use GitHub's private reporting. On the repository page, open the
  **Security** tab and choose **Report a vulnerability**.
- **Or email** the maintainer, Kemal Damsara: kemaldamsara2001@gmail.com, with
  "deb-sec-audit security" in the subject.

Please include:
- the version (`deb-sec-audit --version`) and operating system;
- what an attacker could do;
- steps or a proof of concept to reproduce it.

Remove hostnames, IP addresses, usernames and other details of your own systems from
any report or scan output you share.

I aim to acknowledge a report within 7 days. I will work on a fix with you and credit
you in the release notes unless you prefer otherwise. Please give me reasonable time
to release a fix before you disclose the problem publicly.

## In scope

Vulnerabilities **in this tool**, for example:

- command or script injection through scanned data (file contents, service names,
  package names, advisory text) into the generated `remediate.sh` or `remediate.ps1`
- a scan that changes the system (scans are meant to be read-only)
- unsafe file handling, such as following symlinks when writing reports, baselines or
  backups
- network data from OSV, Microsoft, SOFA, CVE records or CISA being trusted in a way
  that leads to code execution
- certificate verification being bypassed

Out of scope: the vulnerabilities the tool *reports* on your machines (report those to
the vendor), and findings that require an attacker who already controls the machine
with the same privileges.

## Security design, briefly

- **Read-only scans.** `scan` only reads files and runs read-only commands. On Windows,
  the PowerShell collector is passed in plain text (`-Command`), never encoded, so
  endpoint logs show exactly what ran.
- **Fixes are dry-run by default.** Remediation scripts change nothing until you run
  them with `--apply` / `-Apply` as root or Administrator. They back up every file or
  registry key first.
- **Network use.** Only HTTPS GET requests to the advisory sources listed in the README,
  with certificate verification always on. There is no telemetry. What does leave the
  machine:
  - package names and versions (to OSV);
  - the Windows product name (to Microsoft);
  - the CVE identifiers being looked up (to Microsoft and the CVE record repository).
    These reveal the patch level, but no hostname, address or user.

  `--skip-cve` and `--offline` make no network calls.
- **No AI.** No AI or LLM services or libraries are used.
