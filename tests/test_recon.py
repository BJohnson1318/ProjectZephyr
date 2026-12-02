import ipaddress
from modules import recon
import pytest
from unittest.mock import MagicMock, Mock


def test_recon_initialization(monkeypatch, capsys):

    def fake_port_check(target, port):
        return True

    def fake_http_probe(target, port):
        return {
            "service": "HTTP",
            "status": 200,
            "header": "TestServer"
        }

    monkeypatch.setattr(
        recon,
        "check_tcp_port",
        fake_port_check
    )

    monkeypatch.setattr(
        recon,
        "probe_http_service",
        fake_http_probe
    )

    test_ip = ipaddress.ip_address("127.0.0.1")

    recon.run_recon(test_ip, [8000])

    captured = capsys.readouterr()

    assert "Port 8000: OPEN" in captured.out
    assert "HTTP" in captured.out
    assert "200" in captured.out
    assert "TestServer" in captured.out

# --------------------------------------------------
# Authorized Scope Propagation - Reconnaissance
# --------------------------------------------------

def test_recon_propagates_authorized_scope(monkeypatch):
    """Both TCP and HTTP probes receive the same scope."""

    scope = [
        "127.0.0.0/8",
        "192.168.56.10/32"
    ]

    calls = []

    def fake_tcp(target, port, *, allowed_networks):
        calls.append(
            ("tcp", str(target), port, allowed_networks)
        )
        return True

    def fake_http(target, port, *, allowed_networks):
        calls.append(
            ("http", str(target), port, allowed_networks)
        )

        return {
            "service": "HTTP",
            "status": 200,
            "header": "LabServer"
        }

    monkeypatch.setattr(
        recon,
        "check_tcp_port",
        fake_tcp
    )

    monkeypatch.setattr(
        recon,
        "probe_http_service",
        fake_http
    )

    result = recon.run_recon(
        "192.168.56.10",
        [8000],
        allowed_networks=scope
    )

    assert calls == [
        ("tcp", "192.168.56.10", 8000, scope),
        ("http", "192.168.56.10", 8000, scope)
    ]

    assert result["target"] == "192.168.56.10"
    assert result["ports"][0]["state"] == "open"


# --------------------------------------------------
# TCP connection enforces authorization itself
# --------------------------------------------------

def test_tcp_connection_revalidates_scope(monkeypatch):
    scope = ["192.168.56.10/32"]

    fake_connection = MagicMock()

    connection_factory = Mock(
        return_value=fake_connection
    )

    monkeypatch.setattr(
        recon.socket,
        "create_connection",
        connection_factory
    )

    # Explicitly authorized host is accepted.
    result = recon.check_tcp_port(
        "192.168.56.10",
        8000,
        allowed_networks=scope
    )

    assert result is True

    connection_factory.assert_called_once_with(
        ("192.168.56.10", 8000),
        timeout=1
    )

    # Neighboring host is not authorized.
    with pytest.raises(ValueError):
        recon.check_tcp_port(
            "192.168.56.11",
            8000,
            allowed_networks=scope
        )

    # Unauthorized request did not create a connection.
    assert connection_factory.call_count == 1


# --------------------------------------------------
# Reject unauthorized scopes before scanning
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
def test_recon_rejects_unauthorized_scope(
    monkeypatch,
    target,
    scope
):
    def unexpected_connection(*args, **kwargs):
        pytest.fail("Unauthorized target reached TCP scanning")

    monkeypatch.setattr(
        recon,
        "check_tcp_port",
        unexpected_connection
    )

    with pytest.raises(ValueError):
        recon.run_recon(
            target,
            [8000],
            allowed_networks=scope
        )


# --------------------------------------------------
# Direct reconnaissance calls retain the port limit
# --------------------------------------------------

def test_recon_rejects_more_than_ten_ports(monkeypatch):
    def unexpected_connection(*args, **kwargs):
        pytest.fail("Too many ports reached TCP scanning")

    monkeypatch.setattr(
        recon,
        "check_tcp_port",
        unexpected_connection
    )

    with pytest.raises(ValueError, match="10"):
        recon.run_recon(
            "127.0.0.1",
            list(range(8000, 8011))
        )
