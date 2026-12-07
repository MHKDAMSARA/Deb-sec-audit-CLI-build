# Contributing

Thanks for helping. Bug reports, real-world results from your own machines, new checks
and fixes are all welcome.

## Getting started

```bash
git clone https://github.com/MHKDAMSARA/Deb-sec-audit-CLI-build.git
cd Deb-sec-audit-CLI-build
python3 -m venv .venv && . .venv/bin/activate     # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
make lint     # ruff check + ruff format --check
make test     # pytest
```

The suite runs on Linux, Windows and macOS. Every test gets its own temporary cache, and
real network access is blocked, so tests are fast and repeatable.

## Ground rules

- **Deterministic.** The same input always gives the same output. No AI or LLM libraries
  or services, and no randomness.
- **Few dependencies.** The runtime needs only `typer`, `rich` and `httpx`. Please open
  an issue before proposing another.
- **Read-only scans.** `scan` must never change the machine. Fixes go into the dry-run
  remediation scripts, which back up what they change.
- **Generic test data.** Use synthetic fixtures only: `127.0.0.1`, `192.0.2.x`,
  `0.0.0.0`, `*.example` hostnames and made-up identifiers. Never commit real
  hostnames, IP addresses, usernames or scan output from your own machines.
- **Evidence.** Every control reports its severity and where its value came from
  (`file:line`, a command, a registry value or a documented default).
- **Graceful degradation.** A missing tool or file makes a control `SKIP`, never a crash
  or a false `FAIL`.

## Pull requests

1. Add or update tests. HTTP is mocked with `httpx.MockTransport` (see
   `tests/test_os_cve.py` and `tests/test_cve_cache.py`).
2. Run `make lint` and `make test`. Without make: `python -m ruff check .`,
   `python -m ruff format --check .` and `python -m pytest`.
3. Explain in the pull request what you changed, what you tested, and on which OS.
   `CHANGELOG.md` is updated when the next bug-fix release is made.

## Sharing real-world results

Results from real machines are valuable, especially from:
- Macs with FileVault on or MDM profiles;
- domain-joined Windows PCs;
- Windows 10, Windows on ARM and non-English Windows;
- bare-metal Linux servers.

Open an issue with the OS and version, the summary panel, and any control that looked
wrong. Remove hostnames, IP addresses and usernames first.
