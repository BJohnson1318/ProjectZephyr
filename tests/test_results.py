
import pytest
from modules import recon


def test_results_dictionary(monkeypatch):
    def fake_port_check(target, port):
        return False

    monkeypatch.setattr(
        recon, "check_tcp_port", fake_port_check
    )

    result = recon.run_recon("127.0.0.1", [8000])

    assert isinstance(result, dict)
    assert result["target"] == "127.0.0.1"
    assert isinstance(result["ports"], list)


def test_open_port_results(monkeypatch):
    def fake_port_check(target, port):
        return True

    def fake_http_probe(target, port):
        return {
            "service": "HTTP",
            "status": 200,
            "header": "TestServer"
        }

    monkeypatch.setattr(
        recon, "check_tcp_port", fake_port_check
    )
    monkeypatch.setattr(
        recon, "probe_http_service", fake_http_probe
    )

    result = recon.run_recon("127.0.0.1", [8000])

    assert result["ports"] == [
        {
            "Service": "HTTP",
            "Status": 200,
            "Header": "TestServer"
        }
    ]


def test_closed_port_results(monkeypatch):
    def fake_port_check(target, port):
        return False

    def fake_http_probe(target, port):
        pytest.fail("HTTP probe should not run on a closed port")

    monkeypatch.setattr(
        recon, "check_tcp_port", fake_port_check
    )
    monkeypatch.setattr(
        recon, "probe_http_service", fake_http_probe
    )

    result = recon.run_recon("127.0.0.1", [8000])

    assert result["ports"] == [
        "Port 8000: Connection failed"
    ]


def test_service_error_results(monkeypatch):
    def fake_port_check(target, port):
        return True

    def fake_http_probe(target, port):
        return {
            "error": "Connection timed out"
        }

    monkeypatch.setattr(
        recon, "check_tcp_port", fake_port_check
    )
    monkeypatch.setattr(
        recon, "probe_http_service", fake_http_probe
    )

    result = recon.run_recon("127.0.0.1", [8000])

    assert result["ports"] == [
        {
            "Error": "Connection timed out"
        }
    ]


def test_multiple_port_results(monkeypatch):
    def fake_port_check(target, port):
        return port == 8000

    def fake_http_probe(target, port):
        return {
            "service": "HTTP",
            "status": 200,
            "header": "TestServer"
        }

    monkeypatch.setattr(
        recon, "check_tcp_port", fake_port_check
    )
    monkeypatch.setattr(
        recon, "probe_http_service", fake_http_probe
    )

    result = recon.run_recon(
        "127.0.0.1",
        [8000, 8001]
    )

    assert result["target"] == "127.0.0.1"
    assert len(result["ports"]) == 2

    assert result["ports"][0] == {
        "Service": "HTTP",
        "Status": 200,
        "Header": "TestServer"
    }

    assert result["ports"][1] == (
        "Port 8001: Connection failed"
    )
