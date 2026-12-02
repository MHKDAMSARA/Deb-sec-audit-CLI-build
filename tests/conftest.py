"""Shared pytest fixtures and fakes. All data is generic/synthetic."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from pathlib import Path

import httpx
import pytest

from deb_sec_audit._utils import CommandResult

SS_OUTPUT = """\
Netid State  Recv-Q Send-Q  Local Address:Port  Peer Address:Port Process
udp   UNCONN 0      0       127.0.0.53%lo:53         0.0.0.0:*     users:(("systemd-resolve",pid=401,fd=13))
tcp   LISTEN 0      128           0.0.0.0:22         0.0.0.0:*     users:(("sshd",pid=812,fd=3))
tcp   LISTEN 0      128              [::]:22            [::]:*     users:(("sshd",pid=812,fd=4))
tcp   LISTEN 0      511         127.0.0.1:6379       0.0.0.0:*     users:(("redis-server",pid=900,fd=6))
tcp   LISTEN 0      511       192.0.2.10:80          0.0.0.0:*     users:(("nginx",pid=1001,fd=6),("nginx",pid=1002,fd=6))
tcp   LISTEN 0      244             [::1]:5432          [::]:*     users:(("postgres",pid=700,fd=5))
tcp   LISTEN 0      4096                *:9100             *:*
"""


LAB_DIR = Path(__file__).resolve().parent.parent / "examples" / "vuln-lab"


def systemctl_show(
    *,
    nnp: str = "no",
    protect_system: str = "no",
    protect_home: str = "no",
    private_tmp: str = "no",
    active: str = "active",
    load: str = "loaded",
    pid: int = 0,
    fragment: str = "",
) -> str:
    return (
        f"LoadState={load}\nActiveState={active}\nMainPID={pid}\nFragmentPath={fragment}\n"
        f"NoNewPrivileges={nnp}\nProtectSystem={protect_system}\n"
        f"ProtectHome={protect_home}\nPrivateTmp={private_tmp}\n"
    )


def write_tree(root: Path, files: dict[str, str]) -> Path:
    """Create ``files`` (relative path -> content) under ``root``; returns ``root``."""
    for rel, content in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    return root


class FakeRunner:
    """Deterministic command runner keyed by the argv prefix."""

    def __init__(self, responses: dict[tuple[str, ...], CommandResult | None]) -> None:
        self.responses = responses
        self.calls: list[tuple[str, ...]] = []

    def __call__(self, args: Sequence[str]) -> CommandResult | None:
        argv = tuple(args)
        self.calls.append(argv)
        for length in range(len(argv), 0, -1):
            if argv[:length] in self.responses:
                return self.responses[argv[:length]]
        return None


def ok(stdout: str) -> CommandResult:
    return CommandResult(0, stdout, "")


@pytest.fixture(autouse=True)
def isolated_cache_and_network(
    tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    """No test touches the user's advisory cache or the real network.

    Tests that exercise HTTP pass an ``httpx.MockTransport``; anything that would
    reach a real server (OSV, MSRC, SOFA, CVE records, CISA KEV) fails at once.
    """
    monkeypatch.setenv("DEB_SEC_AUDIT_CACHE_DB", str(tmp_path_factory.mktemp("cache") / "osv.db"))

    def no_network(self: httpx.HTTPTransport, request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError(f"network disabled in tests: {request.url}", request=request)

    monkeypatch.setattr(httpx.HTTPTransport, "handle_request", no_network)


@pytest.fixture
def make_proc(tmp_path: Path) -> Callable[[dict[str, str]], Path]:
    """Create a fake ``/proc`` tree with the given sysctl values."""

    def _make(values: dict[str, str]) -> Path:
        root = tmp_path / "proc"
        for key, value in values.items():
            path = root / "sys" / Path(*key.split("."))
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(f"{value}\n", encoding="utf-8")
        return root

    return _make
