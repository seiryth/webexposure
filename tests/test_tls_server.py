"""Try the TLS code on a real server on this computer.

The other tests replace the handshake, so they can't notice when we stop checking
certificates properly. The server and its certificates are made for each test.
"""

import socket
import ssl
from collections.abc import Callable, Iterator
from contextlib import suppress
from datetime import UTC, datetime, timedelta
from pathlib import Path
from threading import Thread

import pytest
import trustme

from webexposure import network

HOST = "127.0.0.1"

StartServer = Callable[..., int]


@pytest.fixture
def authority(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> trustme.CA:
    """Make a certificate authority that this computer trusts during the test."""
    ca = trustme.CA()
    file = tmp_path / "ca.pem"
    ca.cert_pem.write_to_path(str(file))
    monkeypatch.setenv("SSL_CERT_FILE", str(file))
    return ca


@pytest.fixture
def start_server() -> Iterator[StartServer]:
    """Start servers that shake hands with one visitor. Returns the port."""
    servers: list[tuple[socket.socket, Thread]] = []

    def start(
        cert: trustme.LeafCert, version: ssl.TLSVersion = ssl.TLSVersion.TLSv1_3
    ) -> int:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = version
        context.maximum_version = version
        cert.configure_cert(context)
        server = socket.create_server((HOST, 0))
        server.settimeout(5)

        def answer() -> None:
            # A visitor that doesn't like the certificate hangs up.
            with suppress(OSError):
                connection, _ = server.accept()
                with connection:
                    connection.settimeout(5)
                    context.wrap_socket(connection, server_side=True).close()

        thread = Thread(target=answer)
        thread.start()
        servers.append((server, thread))
        port: int = server.getsockname()[1]
        return port

    yield start
    for server, thread in servers:
        thread.join()
        server.close()


def test_trusted_certificate(authority: trustme.CA, start_server: StartServer) -> None:
    expires = datetime.now(UTC).replace(microsecond=0) + timedelta(days=30)
    port = start_server(authority.issue_cert(HOST, not_after=expires))

    result = network.fetch_certificate(HOST, port)

    assert result.error is None
    assert result.not_after == expires


def test_expired_certificate(authority: trustme.CA, start_server: StartServer) -> None:
    yesterday = datetime.now(UTC) - timedelta(days=1)
    cert = authority.issue_cert(
        HOST, not_before=yesterday - timedelta(days=90), not_after=yesterday
    )

    result = network.fetch_certificate(HOST, start_server(cert))

    assert result.not_after is None
    assert "expired" in str(result.error)


def test_certificate_of_another_site(
    authority: trustme.CA, start_server: StartServer
) -> None:
    port = start_server(authority.issue_cert("other.example"))

    result = network.fetch_certificate(HOST, port)

    assert result.not_after is None
    assert "not valid for" in str(result.error)


@pytest.mark.usefixtures("authority")
def test_certificate_from_an_unknown_authority(start_server: StartServer) -> None:
    port = start_server(trustme.CA().issue_cert(HOST))

    result = network.fetch_certificate(HOST, port)

    assert result.not_after is None
    assert "issuer" in str(result.error)


@pytest.mark.parametrize("version", [ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3])
def test_only_the_version_of_the_server_is_accepted(
    start_server: StartServer, version: ssl.TLSVersion
) -> None:
    # The version test must also work when the certificate is bad, as it is here.
    cert = trustme.CA().issue_cert("other.example")

    for asked in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
        port = start_server(cert, version)
        assert network.probe_tls_version(HOST, asked, port) is (asked is version)
