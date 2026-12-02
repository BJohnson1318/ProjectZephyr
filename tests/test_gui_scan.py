"""GUI scan integration tests without opening a desktop window."""

import pytest

import gui


# --------------------------------------------------
# Reconnaissance scanning
# --------------------------------------------------

def test_execute_recon_scan(monkeypatch):
    calls = []

    def fake_recon(target, ports):
        calls.append((str(target), ports))

        return {
            "target": str(target),
            "ports": [
                {
                    "port": 8000,
                    "state": "open",
                    "service": None
                },
                {
                    "port": 8001,
                    "state": "Connection Failed",
                    "service": None
                }
            ]
        }

    monkeypatch.setattr(
        gui,
        "run_recon",
        fake_recon
    )

    text = gui.execute_scan(
        "recon",
        "127.0.0.1",
        "8000-8001"
    )

    assert calls == [
        ("127.0.0.1", [8000, 8001])
    ]

    assert "Module: Reconnaissance" in text
    assert "Total Ports: 2" in text
    assert "Open Ports: 1" in text
    assert "Port: 8000" in text


# --------------------------------------------------
# Web scanning and finding validation
# --------------------------------------------------

def test_execute_web_scan_with_validation(monkeypatch):
    calls = []

    def fake_web(target, port, *, use_https=False):
        calls.append((str(target), port, use_https))

        return {
            "target": str(target),
            "port": port,
            "protocol": "https" if use_https else "http",
            "status": 200,
            "findings": [
                {
                    "header": "Content-Security-Policy",
                    "status": "missing",
                    "reason": "Header was not provided"
                }
            ],
            "validation": {
                "validated_findings": [
                    {
                        "header": "Content-Security-Policy",
                        "finding_status": "missing",
                        "validation_status": "supported",
                        "reason": "Missing header confirmed"
                    }
                ]
            }
        }

    monkeypatch.setattr(
        gui,
        "check_web_security",
        fake_web
    )

    text = gui.execute_scan(
        "web",
        "127.0.0.1",
        "8000",
        True
    )

    assert calls == [
        ("127.0.0.1", 8000, True)
    ]

    assert "Module: Web Security" in text
    assert "Protocol: https" in text
    assert "Header: Content-Security-Policy" in text
    assert "Validation: Supported" in text
    assert "Reason: Missing header confirmed" in text


# --------------------------------------------------
# Failed HTTP request
# --------------------------------------------------

def test_failed_web_scan_displays_failure_report(monkeypatch):

    def fake_web(target, port, *, use_https=False):
        return {
            "target": str(target),
            "port": port,
            "protocol": "http",
            "error": "HTTP request failed: Connection refused"
        }

    monkeypatch.setattr(
        gui,
        "check_web_security",
        fake_web
    )

    text = gui.execute_scan(
        "web",
        "127.0.0.1",
        "8000"
    )

    assert "Status: Failed" in text
    assert "Summary unavailable." in text
    assert "SCAN ERROR" in text
    assert "Connection refused" in text


# --------------------------------------------------
# Invalid inputs must not trigger scanning
# --------------------------------------------------

@pytest.mark.parametrize(
    "module,target,ports",
    [
        ("recon", "8.8.8.8", "8000"),
        ("recon", "127.0.0.1", "invalid"),
        ("recon", "127.0.0.1", "8000-8010"),
        ("web", "127.0.0.1", "8000-8001"),
        ("unknown", "127.0.0.1", "8000")
    ]
)
def test_invalid_inputs_do_not_scan(
    monkeypatch,
    module,
    target,
    ports
):

    def fail_if_scanned(*args, **kwargs):
        pytest.fail(
            "No scan should run for invalid input"
        )

    monkeypatch.setattr(
        gui,
        "run_recon",
        fail_if_scanned
    )

    monkeypatch.setattr(
        gui,
        "check_web_security",
        fail_if_scanned
    )

    with pytest.raises(ValueError):
        gui.execute_scan(
            module,
            target,
            ports
        )
