"""GUI scan integration tests without opening a desktop window."""

import queue
from unittest.mock import Mock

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

# --------------------------------------------------
# Phase 6 Task 4 - GUI results presentation
# --------------------------------------------------

@pytest.mark.parametrize(
    "line, expected_tag",
    [
        ("SCAN SUMMARY", "section_heading"),
        ("FINDING DETAILS", "section_heading"),
        ("Total Ports: 2", "summary"),
        ("State: open", "supported"),
        ("State: Connection Failed", "warning"),
        ("Finding: Missing", "warning"),
        ("Validation: Supported", "supported"),
        ("Validation: Contradicted", "contradicted"),
        ("Validation: Inconclusive", "inconclusive"),
        ("Validation: Unavailable", "unavailable"),
        ("Validation Error: Validation failed", "error"),
        ("Error: Connection refused", "error"),
        ("Reason: Missing header confirmed", None)
    ]
)
def test_report_line_styling(line, expected_tag):
    assert gui.report_line_tag(line) == expected_tag


# --------------------------------------------------
# Failed scan status is preserved
# --------------------------------------------------

def test_execute_scan_returns_failure_status(monkeypatch):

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

    formatted, status = gui.execute_scan(
        "web",
        "127.0.0.1",
        "8000",
        include_status=True
    )

    assert status == "failed"
    assert "Status: Failed" in formatted
    assert "Connection refused" in formatted


# --------------------------------------------------
# Worker reports request failures separately
# --------------------------------------------------

def test_worker_classifies_failed_request(monkeypatch):

    def fake_execute(*args, **kwargs):
        assert kwargs["include_status"] is True
        return "Failure report", "failed"

    monkeypatch.setattr(
        gui,
        "execute_scan",
        fake_execute
    )

    # Construct without opening a tkinter window.
    app = gui.ZephyrGUI.__new__(gui.ZephyrGUI)
    app.result_queue = queue.Queue()

    app.run_scan_worker(
        "web",
        "127.0.0.1",
        "8000",
        False
    )

    result_type, message = app.result_queue.get_nowait()

    assert result_type == "request_failed"
    assert message == "Failure report"


# --------------------------------------------------
# Queue results update the correct status label
# --------------------------------------------------

@pytest.mark.parametrize(
    "result_type, expected_status",
    [
        ("success", "Scan finished"),
        (
            "request_failed",
            "Scan finished — request failed"
        ),
        ("error", "Scan error")
    ]
)
def test_queue_updates_status_without_desktop(
    result_type,
    expected_status
):
    app = gui.ZephyrGUI.__new__(gui.ZephyrGUI)

    app.result_queue = queue.Queue()
    app.result_queue.put((result_type, "Test result"))

    app.status_var = Mock()
    app.scan_button = Mock()
    app.display_result = Mock()
    app.scanning = True

    app.check_scan_queue()

    app.status_var.set.assert_called_once_with(
        expected_status
    )

    app.display_result.assert_called_once_with(
        "Test result"
    )

    app.scan_button.configure.assert_called_once_with(
        state="normal"
    )

    assert app.scanning is False


# --------------------------------------------------
# Validation errors override supported findings
# --------------------------------------------------

def test_gui_validation_error_priority(monkeypatch):

    def fake_web(target, port, *, use_https=False):
        return {
            "target": str(target),
            "port": port,
            "protocol": "http",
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
                ],
                "error": "Validation failed"
            }
        }

    monkeypatch.setattr(
        gui,
        "check_web_security",
        fake_web
    )

    formatted, status = gui.execute_scan(
        "web",
        "127.0.0.1",
        "8000",
        include_status=True
    )

    assert status == "completed"
    assert "Summary unavailable." in formatted
    assert "Validation Error: Validation failed" in formatted
    assert "Validation: Supported" not in formatted
    assert "Validation: Unavailable" in formatted
    assert "Header: Content-Security-Policy" in formatted
