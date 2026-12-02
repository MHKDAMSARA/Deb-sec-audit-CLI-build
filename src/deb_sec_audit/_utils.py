"""Shared helpers: subprocess execution with graceful degradation."""

from __future__ import annotations

import os
import shutil
import subprocess
from collections.abc import Callable, Sequence
from dataclasses import dataclass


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
