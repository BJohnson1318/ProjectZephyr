import pytest
import socket
from unittest.mock import MagicMock

from modules.recon import check_tcp_port


def test_open_port(monkeypatch):
    def fake_connection(*args, **kwargs):
        return MagicMock()

    monkeypatch.setattr(socket, "create_connection", fake_connection)

    result = check_tcp_port("127.0.0.1", 8000)

    assert result is True


def test_closed_port(monkeypatch):
    def fake_connection(*args, **kwargs):
        raise ConnectionRefusedError

    monkeypatch.setattr(socket, "create_connection", fake_connection)

    result = check_tcp_port("127.0.0.1", 8000)

    assert result is False


def test_connection_timeout(monkeypatch):
    def fake_connection(*args, **kwargs):
        raise socket.timeout

    monkeypatch.setattr(socket, "create_connection", fake_connection)

    result = check_tcp_port("127.0.0.1", 8000)

    assert result is False


def test_invalid_port():
    with pytest.raises(ValueError):
        check_tcp_port("127.0.0.1", 70000)


def test_out_of_scope():
    with pytest.raises(ValueError):
        check_tcp_port("8.8.8.8", 8000)


def test_float_port():
    with pytest.raises(ValueError):
        check_tcp_port("127.0.0.1", 8000.5)