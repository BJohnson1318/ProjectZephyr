import json

import pytest
import main as zephyr_main

from main import (
    display_validation_results,
    save_scan_report
)

# --------------------------------------------------
# Supported validation output
# --------------------------------------------------

def test_display_supported_finding(capsys):
    validation = {
        "validated_findings": [
            {
                "header": "Content-Security-Policy",
                "finding_status": "missing",
                "validation_status": "supported",
                "reason": "Missing header confirmed"
            }
        ]
    }

    display_validation_results(validation)

    captured = capsys.readouterr()

    assert "FINDING VALIDATION RESULTS" in captured.out
    assert "Header : Content-Security-Policy" in captured.out
    assert "Finding Status : missing" in captured.out
    assert "Validation Status : supported" in captured.out
    assert "Reason : Missing header confirmed" in captured.out
    assert "Validation Error" not in captured.out


# --------------------------------------------------
# Contradicted validation output
# --------------------------------------------------

def test_display_contradicted_finding(capsys):
    validation = {
        "validated_findings": [
            {
                "header": "X-Content-Type-Options",
                "finding_status": "review",
                "validation_status": "contradicted",
                "reason": "Finding does not match assessment evidence"
            }
        ]
    }

    display_validation_results(validation)

    captured = capsys.readouterr()

    assert "Header : X-Content-Type-Options" in captured.out
    assert "Finding Status : review" in captured.out
    assert "Validation Status : contradicted" in captured.out
    assert (
        "Reason : Finding does not match assessment evidence"
        in captured.out
    )


# --------------------------------------------------
# Inconclusive validation output
# --------------------------------------------------

def test_display_inconclusive_finding(capsys):
    validation = {
        "validated_findings": [
            {
                "header": "Referrer-Policy",
                "finding_status": "missing",
                "validation_status": "inconclusive",
                "reason": "Insufficient evidence"
            }
        ]
    }

    display_validation_results(validation)

    captured = capsys.readouterr()

    assert "Header : Referrer-Policy" in captured.out
    assert "Finding Status : missing" in captured.out
    assert "Validation Status : inconclusive" in captured.out
    assert "Reason : Insufficient evidence" in captured.out


# --------------------------------------------------
# Empty validation results
# --------------------------------------------------

def test_display_empty_findings(capsys):
    validation = {
        "validated_findings": []
    }

    display_validation_results(validation)

    captured = capsys.readouterr()

    assert "FINDING VALIDATION RESULTS" in captured.out
    assert "No findings required validation." in captured.out
    assert "Validation Error" not in captured.out
    assert "Header :" not in captured.out


# --------------------------------------------------
# Validation error output
# --------------------------------------------------

def test_display_validation_error(capsys):
    validation = {
        "validated_findings": [],
        "error": "Findings data is unavailable or invalid"
    }

    display_validation_results(validation)

    captured = capsys.readouterr()

    assert (
        "Validation Error : Findings data is unavailable or invalid"
        in captured.out
    )

    assert "No findings required validation." not in captured.out
    assert "Header :" not in captured.out


# --------------------------------------------------
# Multiple validation results
# --------------------------------------------------

def test_display_multiple_findings(capsys):
    validation = {
        "validated_findings": [
            {
                "header": "Content-Security-Policy",
                "finding_status": "missing",
                "validation_status": "supported",
                "reason": "Missing header confirmed"
            },
            {
                "header": "X-Content-Type-Options",
                "finding_status": "review",
                "validation_status": "supported",
                "reason": "Review finding confirmed"
            }
        ]
    }

    display_validation_results(validation)

    captured = capsys.readouterr()

    assert "Header : Content-Security-Policy" in captured.out
    assert "Header : X-Content-Type-Options" in captured.out

    assert captured.out.count("Validation Status : supported") == 2
    assert captured.out.count("FINDING VALIDATION RESULTS") == 1


# --------------------------------------------------
# Validation errors take priority over findings
# --------------------------------------------------

def test_display_validation_error_takes_priority(capsys):
    validation = {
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

    display_validation_results(validation)

    captured = capsys.readouterr()

    assert "Validation Error : Validation failed" in captured.out
    assert "Header :" not in captured.out
    assert "Validation Status :" not in captured.out
    assert "No findings required validation." not in captured.out

# --------------------------------------------------
# Phase 5 Task 5 - CLI report export tests
# --------------------------------------------------

@pytest.fixture
def recon_export_result():
    return {
        "target": "127.0.0.1",
        "ports": [
            {
                "port": 8000,
                "state": "open",
                "service": {
                    "name": "HTTP",
                    "status": 200,
                    "server": "TestServer"
                }
            },
            {
                "port": 8001,
                "state": "Connection Failed",
                "service": None
            }
        ]
    }


# --------------------------------------------------
# JSON export
# --------------------------------------------------

def test_cli_json_export(tmp_path, recon_export_result):
    output_path = tmp_path / "recon.json"

    saved_path = save_scan_report(
        "recon",
        recon_export_result,
        "json",
        output_path
    )

    assert saved_path == output_path
    assert output_path.is_file()

    with output_path.open("r", encoding="utf-8") as file:
        report = json.load(file)

    assert report["module"] == "recon"
    assert report["target"] == "127.0.0.1"
    assert report["scan_status"] == "completed"

    assert report["summary"] == {
        "total_ports": 2,
        "open_ports": 1,
        "connection_failed_ports": 1,
        "service_errors": 0
    }

    assert report["data"] == recon_export_result


# --------------------------------------------------
# Human-readable text export
# --------------------------------------------------

def test_cli_text_export(tmp_path, recon_export_result):
    output_path = tmp_path / "recon.txt"

    saved_path = save_scan_report(
        "recon",
        recon_export_result,
        "text",
        output_path
    )

    assert saved_path == output_path
    assert output_path.is_file()

    content = output_path.read_text(
        encoding="utf-8"
    )

    assert "PROJECT ZEPHYR REPORT" in content
    assert "Module: Reconnaissance" in content
    assert "Target: 127.0.0.1" in content
    assert "Status: Completed" in content

    assert "Total Ports: 2" in content
    assert "Open Ports: 1" in content
    assert "Connection Failed Ports: 1" in content
    assert "Port: 8000" in content


# --------------------------------------------------
# Failed web scans can still be exported
# --------------------------------------------------

@pytest.mark.parametrize(
    "report_format, filename",
    [
        ("json", "failed_web.json"),
        ("text", "failed_web.txt")
    ]
)
def test_cli_failed_web_scan_export(
    tmp_path,
    report_format,
    filename
):
    web_result = {
        "target": "127.0.0.1",
        "port": 8000,
        "protocol": "http",
        "error": "HTTP request failed: Connection refused"
    }

    output_path = tmp_path / filename

    saved_path = save_scan_report(
        "web",
        web_result,
        report_format,
        output_path
    )

    assert saved_path == output_path
    assert output_path.is_file()

    if report_format == "json":
        with output_path.open(
            "r",
            encoding="utf-8"
        ) as file:
            report = json.load(file)

        assert report["scan_status"] == "failed"
        assert report["summary"] is None
        assert report["data"]["error"] == web_result["error"]

    else:
        content = output_path.read_text(
            encoding="utf-8"
        )

        assert "Module: Web Security" in content
        assert "Status: Failed" in content
        assert "Summary unavailable." in content
        assert "Connection refused" in content


# --------------------------------------------------
# Existing reports must not be overwritten
# --------------------------------------------------

@pytest.mark.parametrize(
    "report_format, filename",
    [
        ("json", "existing.json"),
        ("text", "existing.txt")
    ]
)
def test_cli_export_refuses_overwrite(
    tmp_path,
    recon_export_result,
    report_format,
    filename
):
    output_path = tmp_path / filename

    original_content = "Existing report evidence"

    output_path.write_text(
        original_content,
        encoding="utf-8"
    )

    with pytest.raises(FileExistsError):
        save_scan_report(
            "recon",
            recon_export_result,
            report_format,
            output_path
        )

    assert (
        output_path.read_text(encoding="utf-8")
        == original_content
    )


# --------------------------------------------------
# Text export creates missing directories
# --------------------------------------------------

def test_cli_text_export_creates_directories(
    tmp_path,
    recon_export_result
):
    output_path = (
        tmp_path
        / "reports"
        / "nested"
        / "recon.txt"
    )

    assert not output_path.parent.exists()

    saved_path = save_scan_report(
        "recon",
        recon_export_result,
        "text",
        output_path
    )

    assert saved_path == output_path
    assert output_path.is_file()
    assert output_path.parent.is_dir()


# --------------------------------------------------
# Normal scans do not export reports
# --------------------------------------------------

def test_cli_no_export_requested(
    monkeypatch,
    recon_export_result
):
    def unexpected_report_builder(*args, **kwargs):
        pytest.fail(
            "Report builder must not run without export options"
        )

    monkeypatch.setattr(
        zephyr_main,
        "build_scan_report",
        unexpected_report_builder
    )

    saved_path = save_scan_report(
        "recon",
        recon_export_result,
        None,
        None
    )

    assert saved_path is None


# --------------------------------------------------
# Formatting errors must not create files
# --------------------------------------------------

def test_cli_text_format_error_creates_no_file(
    tmp_path,
    monkeypatch,
    recon_export_result
):
    output_path = (
        tmp_path
        / "new_directory"
        / "report.txt"
    )

    def broken_formatter(report):
        raise ValueError("Text formatting failed")

    monkeypatch.setattr(
        zephyr_main,
        "format_report_text",
        broken_formatter
    )

    with pytest.raises(ValueError):
        save_scan_report(
            "recon",
            recon_export_result,
            "text",
            output_path
        )

    assert not output_path.exists()
    assert not output_path.parent.exists()


# --------------------------------------------------
# Unsupported export formats
# --------------------------------------------------

def test_cli_save_rejects_unsupported_format(
    tmp_path,
    recon_export_result
):
    output_path = tmp_path / "report.xml"

    with pytest.raises(ValueError):
        save_scan_report(
            "recon",
            recon_export_result,
            "xml",
            output_path
        )

    assert not output_path.exists()
