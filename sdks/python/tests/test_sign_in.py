"""
Tests for the sign-in with a client certificate, against a server with mutual TLS.
"""

import asyncio
import json
import ssl
import subprocess
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from pytest_httpx import HTTPXMock

from hsm_client import (
    AuthenticationError,
    HsmClient,
    NetworkError,
    RetryConfig,
    create_client,
)


class FakeHsm(ThreadingHTTPServer):
    """A server that gives sessions to clients with a certificate that it trusts."""

    daemon_threads = True

    def __init__(self, folder: Path) -> None:
        super().__init__(("localhost", 0), Handler)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(folder / "server.crt", folder / "server.key")
        context.load_verify_locations(folder / "client.crt")
        context.verify_mode = ssl.CERT_REQUIRED
        # The thread of a connection makes the handshake, so that no client blocks the others.
        self.socket = context.wrap_socket(
            self.socket, server_side=True, do_handshake_on_connect=False
        )
        self.expires_in = 3600
        self.sessions: list[str] = []
        self.valid: set[str] | None = set()
        self.requests: list[str] = []
        self.knows_the_client = True

    @property
    def url(self) -> str:
        return f"https://localhost:{self.server_port}"

    def handle_error(self, request: Any, client_address: Any) -> None:
        pass  # a client without a valid certificate, or one that has gone


class Handler(BaseHTTPRequestHandler):
    server: FakeHsm
    protocol_version = "HTTP/1.1"

    def do_GET(self) -> None:
        authorization = self.headers.get("Authorization")
        self.server.requests.append(f"GET {self.path} {authorization}")
        if self.path == "/health":
            self.answer(200, {"status": "ok", "version": "1", "uptime_seconds": 1})
        elif self.server.valid and authorization in self.server.valid:
            self.answer(200, {"keys": [], "total": 0})
        else:
            self.answer(401, {"error": "AUTH_FAILED", "message": "Authentication failed"})

    def do_POST(self) -> None:
        self.server.requests.append(f"POST {self.path} {self.headers.get('Authorization')}")
        if self.path == "/auth/login" and self.server.knows_the_client:
            token = f"session-{len(self.server.sessions) + 1}:secret"
            self.server.sessions.append(token)
            if self.server.valid is not None:
                self.server.valid.add(f"Bearer {token}")
            self.answer(200, {"token": token, "expires_in": self.server.expires_in})
        else:
            self.answer(401, {"error": "AUTH_FAILED", "message": "Authentication failed"})

    def answer(self, status: int, body: dict[str, Any]) -> None:
        content = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        self.wfile.write(content)

    def log_message(self, format: str, *args: Any) -> None:
        pass


@pytest.fixture(scope="session")
def folder(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """A folder with the certificates of a server and of a client."""
    folder = tmp_path_factory.mktemp("certificates")
    for name in ("server", "client"):
        command = (
            "openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost "
            "-addext subjectAltName=DNS:localhost "
            "-addext keyUsage=critical,digitalSignature,keyCertSign "
            f"-keyout {name}.key -out {name}.crt"
        )
        subprocess.run(command.split(), cwd=folder, check=True, capture_output=True)
    return folder


@pytest.fixture
def hsm(folder: Path) -> Iterator[FakeHsm]:
    with FakeHsm(folder) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        yield server
        server.shutdown()


def client(hsm: FakeHsm, folder: Path, **options: Any) -> HsmClient:
    options = {
        "client_cert": folder / "client.crt",
        "client_key": folder / "client.key",
        "ca_cert": folder / "server.crt",
        "retry": RetryConfig(max_retries=0),
        **options,
    }
    return create_client(hsm.url, **options)


async def test_signs_in_before_the_first_request(hsm: FakeHsm, folder: Path) -> None:
    async with client(hsm, folder) as c:
        assert not c.is_authenticated()
        await c.health()
        await c.list_keys()
        await c.list_keys()
        assert c.is_authenticated()
    assert hsm.requests == [
        "GET /health None",
        "POST /auth/login None",
        "GET /keys Bearer session-1:secret",
        "GET /keys Bearer session-1:secret",
    ]


async def test_certificate_and_key_can_be_in_one_file(
    hsm: FakeHsm, folder: Path, tmp_path: Path
) -> None:
    both = tmp_path / "client.pem"
    both.write_text((folder / "client.key").read_text() + (folder / "client.crt").read_text())
    async with client(hsm, folder, client_cert=str(both), client_key=None) as c:
        await c.list_keys()
    assert hsm.sessions == ["session-1:secret"]


async def test_requests_at_the_same_time_share_a_sign_in(hsm: FakeHsm, folder: Path) -> None:
    async with client(hsm, folder) as c:
        await asyncio.gather(*(c.list_keys() for _ in range(10)))
        assert len(hsm.sessions) == 1
        hsm.valid = set()
        await asyncio.gather(*(c.list_keys() for _ in range(10)))
        assert len(hsm.sessions) == 2


async def test_signs_in_again_before_the_session_ends(
    hsm: FakeHsm, folder: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    now = 1000.0
    monkeypatch.setattr("hsm_client.client.time", SimpleNamespace(monotonic=lambda: now))
    async with client(hsm, folder) as c:
        for now, sessions in ((1000.0, 1), (4239.0, 1), (4240.0, 2), (7479.0, 2), (7480.0, 3)):
            await c.list_keys()
            assert len(hsm.sessions) == sessions, now


async def test_signs_in_again_if_the_server_forgets_the_session(hsm: FakeHsm, folder: Path) -> None:
    async with client(hsm, folder, session_id="old", session_token="secret") as c:
        await c.list_keys()
        hsm.valid = set()
        await c.list_keys()
    assert hsm.requests == [
        "GET /keys Bearer old:secret",
        "POST /auth/login None",
        "GET /keys Bearer session-1:secret",
        "GET /keys Bearer session-1:secret",
        "POST /auth/login None",
        "GET /keys Bearer session-2:secret",
    ]


async def test_gives_up_if_a_new_session_is_refused_too(hsm: FakeHsm, folder: Path) -> None:
    hsm.valid = None
    async with client(hsm, folder) as c:
        with pytest.raises(AuthenticationError):
            await c.list_keys()
    assert hsm.requests == [
        "POST /auth/login None",
        "GET /keys Bearer session-1:secret",
        "POST /auth/login None",
        "GET /keys Bearer session-2:secret",
    ]


async def test_a_refused_sign_in_fails_the_request(hsm: FakeHsm, folder: Path) -> None:
    hsm.knows_the_client = False
    async with client(hsm, folder) as c:
        with pytest.raises(AuthenticationError):
            await c.list_keys()
        assert not c.is_authenticated()
    assert hsm.requests == ["POST /auth/login None"]


async def test_server_and_client_check_each_other(hsm: FakeHsm, folder: Path) -> None:
    unknown = {"client_cert": folder / "server.crt", "client_key": folder / "server.key"}
    none = {"client_cert": None, "client_key": None}
    for options, message in (
        ({"ca_cert": folder / "client.crt"}, "CERTIFICATE_VERIFY_FAILED"),
        ({"ca_cert": None}, "CERTIFICATE_VERIFY_FAILED"),
        # Whether the client gets to read the reason depends on the network.
        (unknown, "ALERT_UNKNOWN_CA|The connection was closed"),
        (none, "ALERT_CERTIFICATE_REQUIRED|The connection was closed"),
    ):
        async with client(hsm, folder, **options) as c:
            with pytest.raises(NetworkError, match=message):
                await c.list_keys()
    assert hsm.requests == []


async def test_a_refused_certificate_is_a_network_error(httpx_mock: HTTPXMock) -> None:
    httpx_mock.add_exception(ssl.SSLError(1, "tlsv13 alert certificate required"))
    async with create_client("https://localhost", retry=RetryConfig(max_retries=0)) as c:
        with pytest.raises(NetworkError, match="alert certificate required"):
            await c.health()


def test_a_mistake_in_the_options_is_an_error(folder: Path) -> None:
    certificate = str(folder / "client.crt")
    for url, option, path, message in (
        ("https://localhost", "client_key", certificate, "client_key needs client_cert"),
        ("https://localhost", "client_cert", "missing.crt", "client_cert"),
        ("https://localhost", "client_cert", "", "client_cert"),
        ("http://localhost", "client_cert", certificate, "need a base_url with https://"),
        ("http://localhost", "ca_cert", certificate, "need a base_url with https://"),
    ):
        options: dict[str, Any] = {option: path}
        with pytest.raises(ValueError, match=message):
            create_client(url, **options)
    # The file has a certificate, but no key.
    with pytest.raises(ssl.SSLError):
        create_client("https://localhost", client_cert=certificate)
