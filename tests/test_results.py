"""Tests for reconnaissance result dictionaries."""

import pytest
from modules import recon


def test_results_dictionary(monkeypatch):
    def fake_port_check(target, port):
        return {
            "state": "closed",
            "reason": "TCP connection refused"
        }

    monkeypatch.setattr(
        recon, "check_tcp_port", fake_port_check
    )

    result = recon.run_recon("127.0.0.1", [8000])

    assert isinstance(result, dict)
    assert result["target"] == "127.0.0.1"
    assert isinstance(result["ports"], list)
    assert len(result["ports"]) == 1


def test_open_port_results(monkeypatch):
    def fake_port_check(target, port):
        return {
            "state": "open",
            "reason": None
        }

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
            "port": 8000,
            "state": "open",
            "service": {
                "name": "HTTP",
                "status": 200,
                "server": "TestServer"
            }
        }
    ]


def test_closed_port_results(monkeypatch):
    def fake_port_check(target, port):
        return {
            "state": "closed",
            "reason": "TCP connection refused"
        }

    def fake_http_probe(target, port):
        pytest.fail(
            "HTTP probe should not run on a closed port"
        )

    monkeypatch.setattr(
        recon, "check_tcp_port", fake_port_check
    )

    monkeypatch.setattr(
        recon, "probe_http_service", fake_http_probe
    )

    result = recon.run_recon("127.0.0.1", [8000])

    assert result["ports"] == [
        {
            "port": 8000,
            "state": "closed",
            "service": None,
            "connection_error": "TCP connection refused"
        }
    ]


def test_service_error_results(monkeypatch):
    def fake_port_check(target, port):
        return {
            "state": "open",
            "reason": None
        }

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
            "port": 8000,
            "state": "open",
            "service": None,
            "error": "Connection timed out"
        }
    ]


def test_multiple_port_results(monkeypatch):
    def fake_port_check(target, port):
        if port == 8000:
            return {
                "state": "open",
                "reason": None
            }

        return {
            "state": "closed",
            "reason": "TCP connection refused"
        }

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
        "port": 8000,
        "state": "open",
        "service": {
            "name": "HTTP",
            "status": 200,
            "server": "TestServer"
        }
    }

    assert result["ports"][1] == {
        "port": 8001,
        "state": "closed",
        "service": None,
        "connection_error": "TCP connection refused"
    }
