"""Run the CLI as ``python -m deb_sec_audit`` (used by scheduled jobs)."""

from deb_sec_audit.cli import app

if __name__ == "__main__":
    app(prog_name="deb-sec-audit")
