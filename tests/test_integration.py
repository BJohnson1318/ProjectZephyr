"""End-to-end CLI reporting tests against controlled localhost services."""

import json
import socket
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest


PROJECT_ROOT = Path(__file__).resolve().parents[1]
MAIN_SCRIPT = PROJECT_ROOT / "main.py"


def run_zephyr(tmp_path, *arguments):
    """Run the real CLI in a subprocess with isolated report output."""
    return subprocess.run(
        [sys.executable, str(MAIN_SCRIPT), *map(str, arguments)],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
        check=False,
    )


@pytest.fixture
def localhost_http_server():
    """Serve predictable HTTP HEAD responses on an OS-selected local port."""

    class TestHandler(BaseHTTPRequestHandler):
        def do_HEAD(self):
            self.server.request_count += 1
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "unsafe-url")
            self.end_headers()

        def log_message(self, format_string, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), TestHandler)
    server.request_count = 0
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


@pytest.fixture
def non_listening_local_port():
    """Reserve a localhost TCP port without listening, to trigger refusal."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as reservation:
        reservation.bind(("127.0.0.1", 0))
        yield reservation.getsockname()[1]


# --------------------------------------------------
# Test 1 - Reconnaissance with JSON export
# --------------------------------------------------

def test_recon_cli_json_export(tmp_path, localhost_http_server):
    port = localhost_http_server.server_address[1]
    output = tmp_path / "reports" / "recon.json"

    result = run_zephyr(
        tmp_path,
        "--module", "recon",
        "--target", "127.0.0.1",
        "--ports", port,
        "--format", "json",
        "--output", output,
    )

    assert result.returncode == 0, result.stdout + result.stderr
    assert "PROJECT ZEPHYR" in result.stdout
    assert "Report saved to:" in result.stdout
    assert output.is_file()

    with output.open("r", encoding="utf-8") as file:
        report = json.load(file)

    assert report["module"] == "recon"
    assert report["target"] == "127.0.0.1"
    assert report["scan_status"] == "completed"
    assert report["summary"]["total_ports"] == 1
    assert report["summary"]["open_ports"] == 1
    assert report["summary"]["service_errors"] == 0
    assert report["data"]["ports"][0]["port"] == port
    assert report["data"]["ports"][0]["state"] == "open"
    assert report["data"]["ports"][0]["service"]["name"] == "HTTP"
    assert localhost_http_server.request_count >= 1


# --------------------------------------------------
# Test 2 - Web security with text export
# --------------------------------------------------

def test_web_cli_text_export(tmp_path, localhost_http_server):
    port = localhost_http_server.server_address[1]
    output = tmp_path / "reports" / "web.txt"

    result = run_zephyr(
        tmp_path,
        "--module", "web",
        "--target", "127.0.0.1",
        "--ports", port,
        "--format", "text",
        "--output", output,
    )

    assert result.returncode == 0, result.stdout + result.stderr
    assert "Report saved to:" in result.stdout
    assert "FINDING VALIDATION RESULTS" in result.stdout
    assert output.is_file()

    content = output.read_text(encoding="utf-8")

    assert "PROJECT ZEPHYR REPORT" in content
    assert "Module: Web Security" in content
    assert "Status: Completed" in content
    assert "SCAN SUMMARY" in content
    assert "FINDING DETAILS" in content
    assert "Header: Content-Security-Policy" in content
    assert "Finding: Missing" in content
    assert "Validation: Supported" in content
    assert "Reason: Missing header confirmed" in content
    assert "Summary unavailable." not in content
    assert localhost_http_server.request_count == 1


# --------------------------------------------------
# Test 3 - Failed web requests still produce reports
# --------------------------------------------------

@pytest.mark.parametrize(
    "report_format, filename",
    [("json", "failed.json"), ("text", "failed.txt")],
)
def test_failed_web_cli_exports_report(
    tmp_path, non_listening_local_port, report_format, filename
):
    output = tmp_path / filename

    result = run_zephyr(
        tmp_path,
        "--module", "web",
        "--target", "127.0.0.1",
        "--ports", non_listening_local_port,
        "--format", report_format,
        "--output", output,
    )

    # The current CLI returns 0 when a failure report is saved.
    assert result.returncode == 0, result.stdout + result.stderr
    assert "Error occurred : HTTP request failed:" in result.stdout
    assert "Report saved to:" in result.stdout
    assert output.is_file()

    if report_format == "json":
        with output.open("r", encoding="utf-8") as file:
            report = json.load(file)

        assert report["module"] == "web"
        assert report["scan_status"] == "failed"
        assert report["summary"] is None
        assert report["data"]["port"] == non_listening_local_port
        assert report["data"]["error"].startswith("HTTP request failed:")

    else:
        content = output.read_text(encoding="utf-8")

        assert "Module: Web Security" in content
        assert "Status: Failed" in content
        assert "Summary unavailable." in content
        assert "SCAN ERROR" in content
        assert "Error: HTTP request failed:" in content


# --------------------------------------------------
# Test 4 - Existing reports must not be overwritten
# --------------------------------------------------

@pytest.mark.parametrize(
    "report_format, filename",
    [("json", "existing.json"), ("text", "existing.txt")],
)
def test_cli_does_not_overwrite_existing_report(
    tmp_path, localhost_http_server, report_format, filename
):
    port = localhost_http_server.server_address[1]
    output = tmp_path / filename
    original_content = "Preserve this previous report"

    output.write_text(original_content, encoding="utf-8")

    result = run_zephyr(
        tmp_path,
        "--module", "web",
        "--target", "127.0.0.1",
        "--ports", port,
        "--format", report_format,
        "--output", output,
    )

    assert result.returncode == 1, result.stdout + result.stderr
    assert "Error:" in result.stdout
    assert "Report saved to:" not in result.stdout
    assert output.read_text(encoding="utf-8") == original_content


# --------------------------------------------------
# Test 5 - Normal CLI without export arguments
# --------------------------------------------------

@pytest.mark.parametrize("module", ["recon", "web"])
def test_cli_without_export_arguments(
    tmp_path, localhost_http_server, module
):
    port = localhost_http_server.server_address[1]

    result = run_zephyr(
        tmp_path,
        "--module", module,
        "--target", "127.0.0.1",
        "--ports", port,
    )

    assert result.returncode == 0, result.stdout + result.stderr
    assert "PROJECT ZEPHYR" in result.stdout
    assert "Report saved to:" not in result.stdout
    assert not list(tmp_path.rglob("*.json"))
    assert not list(tmp_path.rglob("*.txt"))

    if module == "web":
        assert "FINDING VALIDATION RESULTS" in result.stdout
    else:
        assert f"Port {port}: OPEN" in result.stdout


# --------------------------------------------------
# Test 6 - Invalid export arguments before scanning
# --------------------------------------------------

@pytest.mark.parametrize(
    "extra_arguments, expected_error",
    [
        (
            ["--format", "json"],
            "--format and --output must be specified together"
        ),
        (
            ["--output", "unexpected.json"],
            "--format and --output must be specified together"
        ),
        (
            ["--format", "xml", "--output", "unexpected.json"],
            "invalid choice"
        ),
        (
            ["--format", "text", "--output", "   "],
            "--output must be a nonempty file path"
        ),
    ],
)
def test_invalid_export_options_rejected_before_scan(
    tmp_path, localhost_http_server, extra_arguments, expected_error
):
    port = localhost_http_server.server_address[1]

    result = run_zephyr(
        tmp_path,
        "--module", "web",
        "--target", "127.0.0.1",
        "--ports", port,
        *extra_arguments,
    )

    assert result.returncode == 2, result.stdout + result.stderr
    assert expected_error in result.stderr
    assert "PROJECT ZEPHYR" not in result.stdout
    assert localhost_http_server.request_count == 0
    assert not (tmp_path / "unexpected.json").exists()


# --------------------------------------------------
# Test 7 - Preserve findings and validation evidence
# --------------------------------------------------

def test_web_cli_json_preserves_findings_and_validation(
    tmp_path, localhost_http_server
):
    port = localhost_http_server.server_address[1]
    output = tmp_path / "web_evidence.json"

    result = run_zephyr(
        tmp_path,
        "--module", "web",
        "--target", "127.0.0.1",
        "--ports", port,
        "--format", "json",
        "--output", output,
    )

    assert result.returncode == 0, result.stdout + result.stderr
    assert "FINDING VALIDATION RESULTS" in result.stdout
    assert "Validation Status : supported" in result.stdout
    assert output.is_file()

    with output.open("r", encoding="utf-8") as file:
        report = json.load(file)

    data = report["data"]

    assert report["module"] == "web"
    assert report["scan_status"] == "completed"
    assert data["protocol"] == "http"
    assert data["status"] == 200

    assert (
        "Content-Security-Policy"
        in data["security_headers"]["missing"]
    )

    assert (
        data["security_headers"]["present"]["Referrer-Policy"]
        == "unsafe-url"
    )

    findings = data["findings"]
    validated = data["validation"]["validated_findings"]

    assert findings
    assert len(validated) == len(findings)

    assert any(
        finding["header"] == "Content-Security-Policy"
        and finding["status"] == "missing"
        for finding in findings
    )

    assert any(
        finding["header"] == "Referrer-Policy"
        and finding["status"] == "review"
        for finding in findings
    )

    assert all(
        item["validation_status"] == "supported"
        for item in validated
    )

    assert report["summary"]["total_findings"] == len(findings)
    assert report["summary"]["supported"] == len(validated)
    assert localhost_http_server.request_count == 1
