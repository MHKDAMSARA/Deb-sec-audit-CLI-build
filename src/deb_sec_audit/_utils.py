"""Shared helpers: subprocess execution with graceful degradation, and TLS trust."""

from __future__ import annotations

import contextlib
import os
import shutil
import ssl
import subprocess
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path


def one_line(text: object) -> str:
    """``text`` as one line of printable characters, for comments in generated scripts.

    A line break in text from a vendor feed or the system would otherwise end the
    comment, and the rest of the text would run as a command in ``remediate.sh`` or
    ``remediate.ps1``. Control and format characters become spaces too.
    """
    return " ".join("".join(c if c.isprintable() else " " for c in str(text)).split())


def tls_context() -> ssl.SSLContext:
    """Certificate verification that also works behind corporate TLS inspection.

    Trusts the Mozilla CA bundle shipped with httpx (``certifi``), plus the operating
    system's trust store (Windows certificate store, ``/etc/ssl/certs``...), where
    company proxies install their own root certificate, plus an extra PEM bundle named
    by ``SSL_CERT_FILE``. Verification is never turned off.
    """
    try:
        import certifi

        context = ssl.create_default_context(cafile=certifi.where())
    except (ImportError, OSError, ssl.SSLError):
        context = ssl.create_default_context()
    with contextlib.suppress(ssl.SSLError):  # an unreadable OS store keeps bundled roots
        context.load_default_certs()
    extra = os.environ.get("SSL_CERT_FILE")
    if extra and Path(extra).is_file():
        context.load_verify_locations(cafile=extra)
    return context


@dataclass(frozen=True)
class CommandResult:
    """Outcome of an external command."""

    returncode: int
    stdout: str
    stderr: str

    @property
    def ok(self) -> bool:
        return self.returncode == 0


#: A runner takes argv and returns a result, or ``None`` when the binary is unavailable.
CommandRunner = Callable[[Sequence[str]], CommandResult | None]


def run_command(args: Sequence[str], timeout: float = 20.0) -> CommandResult | None:
    """Run ``args`` without a shell, forcing the C locale for stable, parseable output.

    Returns ``None`` if the executable does not exist, cannot be launched or times out,
    so callers can degrade gracefully in minimal containers and CI runners. Bytes that
    do not decode in the locale encoding (localized Windows tools print in the OEM code
    page) are replaced rather than raising.
    """
    if not args:
        return None
    executable = shutil.which(args[0])
    if executable is None:
        return None
    env = {**os.environ, "LC_ALL": "C", "LANG": "C"}
    try:
        proc = subprocess.run(  # argv list, never a shell string
            [executable, *args[1:]],
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout,
            check=False,
            env=env,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    return CommandResult(proc.returncode, proc.stdout or "", proc.stderr or "")
