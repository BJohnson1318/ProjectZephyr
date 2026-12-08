
import pytest
import http.client
from unittest.mock import MagicMock

from modules import recon


@pytest.fixture
def mock_http_connection(monkeypatch):
    # Create a fake HTTP connection
    fake_connection = MagicMock()

    # Create a fake HTTP response
    fake_response = MagicMock()
    fake_response.status = 200
    fake_response.getheader.return_value = "TestServer"

    # Make the connection return our fake response
    fake_connection.getresponse.return_value = fake_response

    # Replace the real HTTPConnection constructor
    fake_constructor = MagicMock(
        return_value=fake_connection
    )

    monkeypatch.setattr(
        http.client,
        "HTTPConnection",
        fake_constructor
    )

    return fake_constructor, fake_connection, fake_response


def test_http_success(mock_http_connection):
    constructor, connection, response = mock_http_connection

    result = recon.probe_http_service("127.0.0.1", 8000)

    assert result == {
        "service": "HTTP",
        "status": 200,
        "header": "TestServer"
    }

    connection.request.assert_called_once_with("HEAD", "/")
    connection.close.assert_called_once()


def test_missing_server_header(mock_http_connection):
    constructor, connection, response = mock_http_connection

    response.getheader.return_value = "Not Provided"

    result = recon.probe_http_service("127.0.0.1", 8000)

    assert result["service"] == "HTTP"
    assert result["status"] == 200
    assert result["header"] == "Not Provided"
    response.getheader.assert_called_once_with(
        "Server", "Not Provided"
    )

    connection.close.assert_called_once()


def test_connection_refused(mock_http_connection):
    constructor, connection, response = mock_http_connection

    connection.request.side_effect = ConnectionRefusedError()

    result = recon.probe_http_service("127.0.0.1", 8000)

    assert result == {
        "error": "Connection refused"
    }

    connection.close.assert_called_once()


def test_connection_timeout(mock_http_connection):
    constructor, connection, response = mock_http_connection

    connection.request.side_effect = TimeoutError()

    result = recon.probe_http_service("127.0.0.1", 8000)

    assert result == {
        "error": "Connection timed out"
    }

    connection.close.assert_called_once()


def test_http_protocol_error(mock_http_connection):
    constructor, connection, response = mock_http_connection

    connection.getresponse.side_effect = http.client.HTTPException(
        "Malformed response"
    )

    result = recon.probe_http_service("127.0.0.1", 8000)

    assert result == {
        "error": "HTTP error: Malformed response"
    }

    connection.close.assert_called_once()


def test_invalid_target(mock_http_connection):
    constructor, connection, response = mock_http_connection

    with pytest.raises(ValueError):
        recon.probe_http_service("hello", 8000)

    constructor.assert_not_called()


def test_invalid_port(mock_http_connection):
    constructor, connection, response = mock_http_connection

    with pytest.raises(ValueError):
        recon.probe_http_service("127.0.0.1", 70000)

    constructor.assert_not_called()


def test_out_of_scope(mock_http_connection):
    constructor, connection, response = mock_http_connection

    with pytest.raises(ValueError):
        recon.probe_http_service("8.8.8.8", 8000)

    constructor.assert_not_called()


# --------------------------------------------------
# Authorized Scope - HTTP Service Probing
# --------------------------------------------------

def test_authorized_http_service_probe(mock_http_connection):
    constructor, connection, response = mock_http_connection

    result = recon.probe_http_service(
        "192.168.56.10",
        8000,
        allowed_networks=["192.168.56.10/32"]
    )

    assert result["service"] == "HTTP"
    assert result["status"] == 200

    constructor.assert_called_once_with(
        "192.168.56.10",
        8000,
        timeout=2
    )

    connection.request.assert_called_once_with(
        "HEAD",
        "/"
    )


# --------------------------------------------------
# Service probe rejects unauthorized connections
# --------------------------------------------------

@pytest.mark.parametrize(
    "target,scope",
    [
        ("192.168.56.10", None),
        (
            "192.168.56.11",
            ["192.168.56.10/32"]
        ),
        (
            "192.168.56.10",
            ["192.168.56.0/24"]
        ),
        (
            "8.8.8.8",
            ["8.8.8.8/32"]
        )
    ]
)
def test_service_probe_scope_rejected_before_connection(
    mock_http_connection,
    target,
    scope
):
    constructor, connection, response = mock_http_connection

    with pytest.raises(ValueError):
        recon.probe_http_service(
            target,
            8000,
            allowed_networks=scope
        )

    constructor.assert_not_called()

# --------------------------------------------------
# HTTP Service Reliability Tests
# --------------------------------------------------

def test_http_response_timeout(mock_http_connection):
    """A listening service may never return HTTP headers."""

    constructor, connection, response = mock_http_connection

    connection.getresponse.side_effect = TimeoutError(
        "Response timed out"
    )

    result = recon.probe_http_service(
        "127.0.0.1",
        8000
    )

    assert result == {
        "error": "Connection timed out"
    }

    connection.request.assert_called_once_with(
        "HEAD", "/"
    )

    connection.close.assert_called_once()


def test_http_connection_reset(mock_http_connection):
    constructor, connection, response = mock_http_connection

    connection.getresponse.side_effect = (
        ConnectionResetError("Connection reset")
    )

    result = recon.probe_http_service(
        "127.0.0.1",
        8000
    )

    assert result == {
        "error": "Connection reset by server"
    }

    connection.close.assert_called_once()


def test_http_remote_disconnect(mock_http_connection):
    """A server may close before sending an HTTP response."""

    constructor, connection, response = mock_http_connection

    connection.getresponse.side_effect = (
        http.client.RemoteDisconnected(
            "Remote end closed connection without response"
        )
    )

    result = recon.probe_http_service(
        "127.0.0.1",
        8000
    )

    assert result == {
        "error": (
            "Server disconnected before sending "
            "an HTTP response"
        )
    }

    connection.close.assert_called_once()


def test_http_malformed_response(mock_http_connection):
    constructor, connection, response = mock_http_connection

    connection.getresponse.side_effect = (
        http.client.BadStatusLine("INVALID HTTP RESPONSE")
    )

    result = recon.probe_http_service(
        "127.0.0.1",
        8000
    )

    assert result["error"].startswith("HTTP error:")
    assert "INVALID HTTP RESPONSE" in result["error"]

    connection.close.assert_called_once()


def test_http_network_error(mock_http_connection):
    constructor, connection, response = mock_http_connection

    connection.request.side_effect = OSError(
        "Network unreachable"
    )

    result = recon.probe_http_service(
        "127.0.0.1",
        8000
    )

    assert result == {
        "error": "Network error: Network unreachable"
    }

    connection.close.assert_called_once()
