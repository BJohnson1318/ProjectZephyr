"""GUI scan integration tests without opening a desktop window."""

import json
import queue
from unittest.mock import Mock

import pytest

import gui
from modules.reporting import build_scan_report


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


# --------------------------------------------------
# Phase 6 Task 5 - GUI Report Export Tests
# --------------------------------------------------

@pytest.fixture
def sample_gui_report():
    return build_scan_report(
        "recon",
        {
            "target": "127.0.0.1",
            "ports": [
                {
                    "port": 8000,
                    "state": "open",
                    "service": None
                }
            ]
        }
    )


# --------------------------------------------------
# Report preservation without an additional scan
# --------------------------------------------------

def test_execute_scan_preserves_report(monkeypatch):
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
                }
            ]
        }

    monkeypatch.setattr(gui, "run_recon", fake_recon)

    formatted, status, report = gui.execute_scan(
        "recon",
        "127.0.0.1",
        "8000",
        include_report=True
    )

    assert len(calls) == 1
    assert status == "completed"
    assert report["module"] == "recon"
    assert report["summary"]["open_ports"] == 1
    assert "PORT DETAILS" in formatted


# --------------------------------------------------
# JSON and text file creation
# --------------------------------------------------

@pytest.mark.parametrize(
    "report_format, filename",
    [
        ("json", "recon.json"),
        ("text", "recon.txt")
    ]
)
def test_save_gui_report(
    tmp_path,
    sample_gui_report,
    report_format,
    filename
):
    output_path = tmp_path / "reports" / filename

    saved_path = gui.save_gui_report(
        sample_gui_report,
        report_format,
        output_path
    )

    assert saved_path == output_path
    assert output_path.is_file()

    if report_format == "json":
        with output_path.open("r", encoding="utf-8") as file:
            saved_report = json.load(file)

        assert saved_report == sample_gui_report

    else:
        content = output_path.read_text(encoding="utf-8")

        assert "PROJECT ZEPHYR REPORT" in content
        assert "Module: Reconnaissance" in content
        assert "Port: 8000" in content


# --------------------------------------------------
# Existing files must remain unchanged
# --------------------------------------------------

@pytest.mark.parametrize("report_format", ["json", "text"])
def test_gui_export_refuses_overwrite(
    tmp_path,
    sample_gui_report,
    report_format
):
    output_path = tmp_path / "existing_report"
    output_path.write_text(
        "Original evidence",
        encoding="utf-8"
    )

    with pytest.raises(FileExistsError):
        gui.save_gui_report(
            sample_gui_report,
            report_format,
            output_path
        )

    assert (
        output_path.read_text(encoding="utf-8")
        == "Original evidence"
    )


# --------------------------------------------------
# Failed HTTP request reports can be exported
# --------------------------------------------------

@pytest.mark.parametrize(
    "report_format, filename",
    [
        ("json", "failed.json"),
        ("text", "failed.txt")
    ]
)
def test_gui_failed_request_export(
    tmp_path,
    report_format,
    filename
):
    report = build_scan_report(
        "web",
        {
            "target": "127.0.0.1",
            "port": 8000,
            "protocol": "http",
            "error": "HTTP request failed: Connection refused"
        }
    )

    output_path = tmp_path / filename

    gui.save_gui_report(
        report,
        report_format,
        output_path
    )

    assert output_path.is_file()

    if report_format == "json":
        with output_path.open("r", encoding="utf-8") as file:
            saved_report = json.load(file)

        assert saved_report["scan_status"] == "failed"
        assert saved_report["summary"] is None

    else:
        content = output_path.read_text(encoding="utf-8")

        assert "Status: Failed" in content
        assert "Connection refused" in content


# --------------------------------------------------
# Worker queues the complete report
# --------------------------------------------------

def test_worker_queues_report(monkeypatch, sample_gui_report):

    def fake_execute(*args, **kwargs):
        assert kwargs["include_report"] is True

        return (
            "Formatted report",
            "completed",
            sample_gui_report
        )

    monkeypatch.setattr(gui, "execute_scan", fake_execute)

    app = gui.ZephyrGUI.__new__(gui.ZephyrGUI)
    app.result_queue = queue.Queue()

    app.run_scan_worker(
        "recon",
        "127.0.0.1",
        "8000",
        False
    )

    result_type, formatted, report = (
        app.result_queue.get_nowait()
    )

    assert result_type == "success"
    assert formatted == "Formatted report"
    assert report is sample_gui_report


# --------------------------------------------------
# The main thread stores and enables the report
# --------------------------------------------------

@pytest.mark.parametrize(
    "result_type",
    ["success", "request_failed"]
)
def test_queue_preserves_report_for_export(
    sample_gui_report,
    result_type
):
    app = gui.ZephyrGUI.__new__(gui.ZephyrGUI)

    app.result_queue = queue.Queue()
    app.result_queue.put(
        (result_type, "Formatted report", sample_gui_report)
    )

    app.status_var = Mock()
    app.scan_button = Mock()
    app.export_button = Mock()
    app.display_result = Mock()
    app.scanning = True
    app.completed_report = None

    app.check_scan_queue()

    assert app.completed_report is sample_gui_report
    assert app.scanning is False

    app.export_button.configure.assert_called_once_with(
        state="normal"
    )


# --------------------------------------------------
# Cancelled dialog must not create a file
# --------------------------------------------------

def test_export_dialog_cancelled(
    monkeypatch,
    sample_gui_report
):
    app = gui.ZephyrGUI.__new__(gui.ZephyrGUI)

    app.scanning = False
    app.completed_report = sample_gui_report
    app.export_format_var = Mock()
    app.export_format_var.get.return_value = "json"
    app.root = Mock()

    monkeypatch.setattr(
        gui.filedialog,
        "asksaveasfilename",
        lambda **kwargs: ""
    )

    def unexpected_export(*args, **kwargs):
        pytest.fail("Export should not occur after cancellation")

    monkeypatch.setattr(
        gui,
        "save_gui_report",
        unexpected_export
    )

    app.export_report()


# --------------------------------------------------
# Export must be blocked without a completed scan
# --------------------------------------------------

@pytest.mark.parametrize(
    "scanning,has_report",
    [
        (True, True),
        (False, False)
    ]
)
def test_export_blocked_without_completed_scan(
    monkeypatch,
    sample_gui_report,
    scanning,
    has_report
):
    app = gui.ZephyrGUI.__new__(gui.ZephyrGUI)

    app.scanning = scanning
    app.completed_report = (
        sample_gui_report if has_report else None
    )

    def unexpected_dialog(*args, **kwargs):
        pytest.fail("Export dialog must remain unavailable")

    monkeypatch.setattr(
        gui.filedialog,
        "asksaveasfilename",
        unexpected_dialog
    )

    app.export_report()


# --------------------------------------------------
# Exporting must never start a second scan
# --------------------------------------------------

def test_export_does_not_rescan(
    tmp_path,
    monkeypatch,
    sample_gui_report
):
    output_path = tmp_path / "export.json"

    def unexpected_scan(*args, **kwargs):
        pytest.fail("Export must not execute a scan")

    monkeypatch.setattr(
        gui,
        "run_recon",
        unexpected_scan
    )

    monkeypatch.setattr(
        gui,
        "check_web_security",
        unexpected_scan
    )

    monkeypatch.setattr(
        gui.filedialog,
        "asksaveasfilename",
        lambda **kwargs: str(output_path)
    )

    monkeypatch.setattr(
        gui.messagebox,
        "showinfo",
        Mock()
    )

    app = gui.ZephyrGUI.__new__(gui.ZephyrGUI)

    app.root = Mock()
    app.scanning = False
    app.completed_report = sample_gui_report
    app.export_format_var = Mock()
    app.export_format_var.get.return_value = "json"

    app.export_report()

    with output_path.open("r", encoding="utf-8") as file:
        saved_report = json.load(file)

    assert saved_report == sample_gui_report


# --------------------------------------------------
# Formatting errors must not create files
# --------------------------------------------------

def test_gui_text_export_error_creates_no_file(
    tmp_path,
    monkeypatch,
    sample_gui_report
):
    output_path = tmp_path / "new_directory" / "report.txt"

    def broken_formatter(report):
        raise ValueError("Formatting failed")

    monkeypatch.setattr(
        gui,
        "format_report_text",
        broken_formatter
    )

    with pytest.raises(ValueError):
        gui.save_gui_report(
            sample_gui_report,
            "text",
            output_path
        )

    assert not output_path.exists()
    assert not output_path.parent.exists()


# --------------------------------------------------
# Phase 6 Task 6 - Start Scan button behavior
# --------------------------------------------------

@pytest.fixture
def start_scan_app():
    """Create the GUI object with mock controls, without tk.Tk()."""

    app = gui.ZephyrGUI.__new__(gui.ZephyrGUI)

    app.scanning = False
    app.completed_report = {"previous": "report"}

    app.module_var = Mock()
    app.module_var.get.return_value = "web"

    app.target_var = Mock()
    app.target_var.get.return_value = "127.0.0.1"

    app.ports_var = Mock()
    app.ports_var.get.return_value = "8000"

    app.https_var = Mock()
    app.https_var.get.return_value = True

    app.status_var = Mock()
    app.scan_button = Mock()
    app.export_button = Mock()
    app.display_result = Mock()
    app.root = Mock()

    return app


def test_start_scan_clears_report_and_starts_one_worker(
    monkeypatch,
    start_scan_app
):
    """Starting a scan resets export state and schedules one worker."""

    app = start_scan_app
    worker = Mock()
    thread_factory = Mock(return_value=worker)

    monkeypatch.setattr(
        gui.threading,
        "Thread",
        thread_factory
    )

    app.start_scan()

    assert app.completed_report is None
    assert app.scanning is True

    app.export_button.configure.assert_called_once_with(
        state="disabled"
    )
    app.scan_button.configure.assert_called_once_with(
        state="disabled"
    )
    app.status_var.set.assert_called_once_with("Scanning...")
    app.display_result.assert_called_once_with("Scanning...")

    thread_factory.assert_called_once_with(
        target=app.run_scan_worker,
        args=("web", "127.0.0.1", "8000", True),
        daemon=True
    )
    worker.start.assert_called_once_with()
    app.root.after.assert_called_once_with(
        100,
        app.check_scan_queue
    )


def test_start_scan_ignores_second_click_while_scanning(
    monkeypatch,
    start_scan_app
):
    """A second click cannot start a second worker or reset state."""

    app = start_scan_app
    worker = Mock()
    thread_factory = Mock(return_value=worker)

    monkeypatch.setattr(
        gui.threading,
        "Thread",
        thread_factory
    )

    app.start_scan()
    app.start_scan()

    assert app.scanning is True
    assert app.completed_report is None

    thread_factory.assert_called_once()
    worker.start.assert_called_once()

    # The second click must not repeat any GUI updates.
    app.status_var.set.assert_called_once_with("Scanning...")
    app.export_button.configure.assert_called_once_with(
        state="disabled"
    )
    app.scan_button.configure.assert_called_once_with(
        state="disabled"
    )
    app.display_result.assert_called_once_with("Scanning...")
    app.root.after.assert_called_once_with(
        100,
        app.check_scan_queue
    )
