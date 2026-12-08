import pytest
import socket
from unittest.mock import MagicMock, Mock

from modules.recon import check_tcp_port


def test_open_port(monkeypatch):
    def fake_connection(*args, **kwargs):
        return MagicMock()

    monkeypatch.setattr(socket, "create_connection", fake_connection)

    result = check_tcp_port("127.0.0.1", 8000)

    assert result == {
        "state": "open",
        "reason": None
    }


def test_closed_port(monkeypatch):
    def fake_connection(*args, **kwargs):
        raise ConnectionRefusedError

    monkeypatch.setattr(socket, "create_connection", fake_connection)

    result = check_tcp_port("127.0.0.1", 8000)

    assert result == {
    "state": "closed",
    "reason": "TCP connection refused"
    }   


def test_connection_timeout(monkeypatch):
    def fake_connection(*args, **kwargs):
        raise socket.timeout

    monkeypatch.setattr(socket, "create_connection", fake_connection)

    result = check_tcp_port("127.0.0.1", 8000)

    assert result == {
    "state": "timeout",
    "reason": "TCP connection timed out"
    }


def test_invalid_port():
    with pytest.raises(ValueError):
        check_tcp_port("127.0.0.1", 70000)


def test_out_of_scope():
    with pytest.raises(ValueError):
        check_tcp_port("8.8.8.8", 8000)


def test_float_port():
    with pytest.raises(ValueError):
        check_tcp_port("127.0.0.1", 8000.5)

# --------------------------------------------------
# TCP Reliability Tests
# --------------------------------------------------

def test_tcp_other_network_error(monkeypatch):
    """Network errors must not be reported as closed ports."""

    def fake_connection(*args, **kwargs):
        raise OSError("Network unreachable")

    monkeypatch.setattr(
        socket,
        "create_connection",
        fake_connection
    )

    result = check_tcp_port("127.0.0.1", 8000)

    assert result == {
        "state": "error",
        "reason": "TCP connection error: Network unreachable"
    }


# --------------------------------------------------
# Unauthorized hosts must not reach socket connections
# --------------------------------------------------

@pytest.mark.parametrize(
    "target,scope",
    [
        ("192.168.56.10", None),
        ("192.168.56.11", ["192.168.56.10/32"]),
        ("192.168.56.10", ["192.168.56.0/24"]),
        ("8.8.8.8", ["8.8.8.8/32"])
    ]
)
def test_tcp_scope_rejected_before_connection(
    monkeypatch,
    target,
    scope
):
    connection = Mock()

    monkeypatch.setattr(
        socket,
        "create_connection",
        connection
    )

    with pytest.raises(ValueError):
        check_tcp_port(
            target,
            8000,
            allowed_networks=scope
        )

    connection.assert_not_called()


# --------------------------------------------------
# Approved private hosts still use the correct timeout
# --------------------------------------------------

def test_tcp_authorized_lab_connection(monkeypatch):
    connection = Mock(return_value=MagicMock())

    monkeypatch.setattr(
        socket,
        "create_connection",
        connection
    )

    result = check_tcp_port(
        "192.168.56.10",
        8000,
        allowed_networks=["192.168.56.10/32"]
    )

    assert result["state"] == "open"

    connection.assert_called_once_with(
        ("192.168.56.10", 8000),
        timeout=1
    )
