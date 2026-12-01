import json
from pathlib import Path

import pytest

from modules.reporting import (
    build_scan_report,
    export_report_json
)


# --------------------------------------------------
# Successful reconnaissance report
# --------------------------------------------------

def test_build_recon_report():
    scan_result = {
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
            }
        ]
    }

    report = build_scan_report("recon", scan_result)

    assert report["schema_version"] == "1.0"
    assert report["module"] == "recon"
    assert report["target"] == "127.0.0.1"

    assert report["scan_status"] == "completed"
    assert report["data"] == scan_result

    assert report["summary"] == {
        "total_ports": 1,
        "open_ports": 1,
        "connection_failed_ports": 0,
        "service_errors": 0
    }

    assert set(report) == {
        "schema_version",
        "module",
        "target",
        "scan_status",
        "summary",
        "data"
    }



# --------------------------------------------------
# Successful web security report
# --------------------------------------------------

def test_build_web_report():
    scan_result = {
        "target": "127.0.0.1",
        "port": 8000,
        "protocol": "http",
        "status": 200,
        "security_headers": {
            "present": {},
            "missing": []
        },
        "assessments": {},
        "findings": [],
        "validation": {
            "validated_findings": []
        }
    }

    report = build_scan_report("web", scan_result)

    assert report["schema_version"] == "1.0"
    assert report["module"] == "web"
    assert report["target"] == "127.0.0.1"
    assert report["scan_status"] == "completed"
    assert report["summary"] == {
        "total_findings": 0,
        "missing": 0,
        "review": 0,
        "supported": 0,
        "contradicted": 0,
        "inconclusive": 0
    }



# --------------------------------------------------
# Failed HTTP request report
# --------------------------------------------------

def test_build_failed_web_report():
    scan_result = {
        "target": "127.0.0.1",
        "port": 8000,
        "protocol": "http",
        "error": "HTTP request failed: Connection refused"
    }

    report = build_scan_report("web", scan_result)

    assert report["module"] == "web"
    assert report["target"] == "127.0.0.1"
    assert report["summary"] is None
    assert report["data"] == scan_result

    assert (
        report["data"]["error"]
        == "HTTP request failed: Connection refused"
    )


# --------------------------------------------------
# Unsupported scanning modules
# --------------------------------------------------

@pytest.mark.parametrize(
    "module",
    [
        "unknown",
        "dns",
        "",
        None
    ]
)
def test_unsupported_module(module):
    scan_result = {
        "target": "127.0.0.1"
    }

    with pytest.raises(ValueError):
        build_scan_report(module, scan_result)


# --------------------------------------------------
# Invalid scan result structures
# --------------------------------------------------

@pytest.mark.parametrize(
    "scan_result",
    [
        None,
        [],
        "invalid result",
        123
    ]
)
def test_invalid_scan_result(scan_result):
    with pytest.raises(ValueError):
        build_scan_report("recon", scan_result)


# --------------------------------------------------
# Missing target
# --------------------------------------------------

def test_missing_target():
    scan_result = {
        "ports": []
    }

    with pytest.raises(ValueError):
        build_scan_report("recon", scan_result)


# --------------------------------------------------
# Invalid target values
# --------------------------------------------------

@pytest.mark.parametrize(
    "target",
    [
        None,
        "",
        "   ",
        123,
        []
    ]
)
def test_invalid_target(target):
    scan_result = {
        "target": target,
        "ports": []
    }

    with pytest.raises(ValueError):
        build_scan_report("recon", scan_result)


# --------------------------------------------------
# Deep copy protects original scan results
# --------------------------------------------------

def test_report_data_is_deep_copy():
    scan_result = {
        "target": "127.0.0.1",
        "ports": [
            {
                "port": 8000,
                "state": "open",
                "service": {
                    "name": "HTTP",
                    "status": 200
                }
            }
        ]
    }

    report = build_scan_report("recon", scan_result)

    # Verify the report contains an independent copy.
    assert report["data"] == scan_result
    assert report["data"] is not scan_result

    # Modify a deeply nested dictionary.
    report["data"]["ports"][0]["service"]["status"] = 404

    # Modify the nested ports list.
    report["data"]["ports"].append(
        {
            "port": 8001,
            "state": "open",
            "service": None
        }
    )

    # Confirm the original scan result remains unchanged.
    assert scan_result["ports"][0]["service"]["status"] == 200
    assert len(scan_result["ports"]) == 1

    # Confirm the report contains the modifications.
    assert report["data"]["ports"][0]["service"]["status"] == 404
    assert len(report["data"]["ports"]) == 2


# --------------------------------------------------
# Preserve nested findings and validation evidence
# --------------------------------------------------

def test_report_preserves_findings_and_validation():
    scan_result = {
        "target": "127.0.0.1",
        "port": 8000,
        "protocol": "http",
        "status": 200,
        "security_headers": {
            "present": {},
            "missing": [
                "Content-Security-Policy"
            ]
        },
        "assessments": {},
        "findings": [
            {
                "header": "Content-Security-Policy",
                "status": "missing",
                "observed_value": None,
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

    report = build_scan_report("web", scan_result)

    assert report["scan_status"] == "completed"
    assert report["data"] == scan_result

    assert (
        report["data"]["security_headers"]
        == scan_result["security_headers"]
    )

    assert (
        report["data"]["assessments"]
        == scan_result["assessments"]
    )

    assert (
        report["data"]["findings"]
        == scan_result["findings"]
    )

    assert (
        report["data"]["validation"]
        == scan_result["validation"]
    )

    # Modify the report's validation evidence.
    report["data"]["validation"]["validated_findings"][0][
        "validation_status"
    ] = "contradicted"

    # Verify the original validation evidence is unchanged.
    assert (
        scan_result["validation"]["validated_findings"][0][
            "validation_status"
        ]
        == "supported"
    )


# --------------------------------------------------
# Individual port failures do not fail the whole scan
# --------------------------------------------------

def test_port_failure_does_not_fail_report():
    scan_result = {
        "target": "127.0.0.1",
        "ports": [
            {
                "port": 8000,
                "state": "Connection Failed",
                "service": None
            }
        ]
    }

    report = build_scan_report("recon", scan_result)

    assert report["scan_status"] == "completed"
    assert report["data"] == scan_result

    assert (
        report["data"]["ports"][0]["state"]
        == "Connection Failed"
    )


# --------------------------------------------------
# Nested validation errors do not fail the whole scan
# --------------------------------------------------

def test_nested_validation_error_is_preserved():
    scan_result = {
        "target": "127.0.0.1",
        "port": 8000,
        "protocol": "http",
        "status": 200,
        "validation": {
            "validated_findings": [],
            "error": "Findings data is unavailable or invalid"
        }
    }

    report = build_scan_report("web", scan_result)

    assert report["scan_status"] == "completed"

    assert (
        report["data"]["validation"]["error"]
        == "Findings data is unavailable or invalid"
    )

    assert report["data"] == scan_result


# --------------------------------------------------
# Top-level error detection uses key presence
# --------------------------------------------------

def test_top_level_error_key_marks_scan_failed():
    scan_result = {
        "target": "127.0.0.1",
        "error": ""
    }

    report = build_scan_report("web", scan_result)

    assert report["scan_status"] == "failed"
    assert "error" in report["data"]

# --------------------------------------------------
# Reporting Task 2 - Reconnaissance summaries
# --------------------------------------------------

def test_recon_summary_mixed_ports():
    scan_result = {
        "target": "127.0.0.1",
        "ports": [
            {
                "port": 8000,
                "state": "open"
            },
            {
                "port": 8001,
                "state": "Connection Failed"
            },
            {
                "port": 8002,
                "state": "closed"
            },
            {
                "port": 8003,
                "state": "open",
                "error": "Service probe failed"
            }
        ]
    }

    report = build_scan_report("recon", scan_result)

    assert report["summary"] == {
        "total_ports": 4,
        "open_ports": 2,
        "connection_failed_ports": 1,
        "service_errors": 1
    }

    assert report["scan_status"] == "completed"
    assert report["data"] == scan_result


def test_recon_summary_empty_ports():
    scan_result = {
        "target": "127.0.0.1",
        "ports": []
    }

    report = build_scan_report("recon", scan_result)

    assert report["summary"] == {
        "total_ports": 0,
        "open_ports": 0,
        "connection_failed_ports": 0,
        "service_errors": 0
    }


# --------------------------------------------------
# Reporting Task 2 - Web security summaries
# --------------------------------------------------

def test_web_summary_mixed_findings_and_validations():
    scan_result = {
        "target": "127.0.0.1",
        "findings": [
            {
                "header": "Content-Security-Policy",
                "status": "missing"
            },
            {
                "header": "X-Frame-Options",
                "status": "missing"
            },
            {
                "header": "X-Content-Type-Options",
                "status": "review"
            }
        ],
        "validation": {
            "validated_findings": [
                {
                    "validation_status": "supported"
                },
                {
                    "validation_status": "contradicted"
                },
                {
                    "validation_status": "inconclusive"
                }
            ]
        }
    }

    report = build_scan_report("web", scan_result)

    assert report["summary"] == {
        "total_findings": 3,
        "missing": 2,
        "review": 1,
        "supported": 1,
        "contradicted": 1,
        "inconclusive": 1
    }

    assert report["scan_status"] == "completed"
    assert report["data"] == scan_result


def test_web_summary_empty_findings():
    scan_result = {
        "target": "127.0.0.1",
        "findings": [],
        "validation": {
            "validated_findings": []
        }
    }

    report = build_scan_report("web", scan_result)

    assert report["summary"] == {
        "total_findings": 0,
        "missing": 0,
        "review": 0,
        "supported": 0,
        "contradicted": 0,
        "inconclusive": 0
    }


# --------------------------------------------------
# Reporting Task 2 - Failed scans
# --------------------------------------------------

@pytest.mark.parametrize(
    "module",
    ["web", "recon"]
)
def test_failed_scan_summary_unavailable(module):
    scan_result = {
        "target": "127.0.0.1",
        "error": "Connection refused"
    }

    report = build_scan_report(module, scan_result)

    assert report["scan_status"] == "failed"
    assert report["summary"] is None
    assert report["data"] == scan_result


# --------------------------------------------------
# Reporting Task 2 - Nested validation errors
# --------------------------------------------------

def test_nested_validation_error_preserved_in_summary():
    scan_result = {
        "target": "127.0.0.1",
        "findings": [
            {
                "header": "Referrer-Policy",
                "status": "missing"
            }
        ],
        "validation": {
            "validated_findings": [],
            "error": "Findings data is unavailable"
        }
    }

    report = build_scan_report("web", scan_result)

    # The scan completed, even though validation failed.
    assert report["scan_status"] == "completed"

    # Validation errors make the summary unavailable.
    assert report["summary"] is None

    # Preserve the original findings and error.
    assert report["data"]["findings"] == scan_result["findings"]

    assert (
        report["data"]["validation"]["error"]
        == "Findings data is unavailable"
    )


# --------------------------------------------------
# Reporting Task 2 - Invalid nested collections
# --------------------------------------------------

def test_web_summary_malformed_collections_safe():
    scan_result = {
        "target": "127.0.0.1",
        "findings": None,
        "validation": {
            "validated_findings": None
        }
    }

    report = build_scan_report("web", scan_result)

    assert report["scan_status"] == "completed"
    assert report["summary"] is None

    # The original malformed data must be preserved.
    assert report["data"] == scan_result

# --------------------------------------------------
# Reporting Task 2 - Missing evidence regression tests
# --------------------------------------------------

def test_missing_findings_does_not_mean_zero():
    scan_result = {
        "target": "127.0.0.1",
        "validation": {
            "validated_findings": []
        }
    }

    report = build_scan_report("web", scan_result)

    assert report["scan_status"] == "completed"
    assert report["summary"] is None
    assert report["data"] == scan_result


def test_missing_ports_does_not_mean_zero():
    scan_result = {
        "target": "127.0.0.1"
    }

    report = build_scan_report("recon", scan_result)

    assert report["scan_status"] == "completed"
    assert report["summary"] is None


def test_missing_validation_does_not_mean_zero():
    scan_result = {
        "target": "127.0.0.1",
        "findings": []
    }

    report = build_scan_report("web", scan_result)

    assert report["scan_status"] == "completed"
    assert report["summary"] is None


# --------------------------------------------------
# Invalid reconnaissance evidence
# --------------------------------------------------

@pytest.mark.parametrize(
    "invalid_ports",
    [
        None,
        {},
        "invalid",
        123
    ]
)
def test_invalid_ports_summary_unavailable(invalid_ports):
    scan_result = {
        "target": "127.0.0.1",
        "ports": invalid_ports
    }

    report = build_scan_report("recon", scan_result)

    assert report["summary"] is None
    assert report["data"]["ports"] == invalid_ports


@pytest.mark.parametrize(
    "invalid_port",
    [
        None,
        "invalid",
        {},
        {"state": None},
        {"state": "unknown"}
    ]
)
def test_malformed_port_entry_summary_unavailable(invalid_port):
    scan_result = {
        "target": "127.0.0.1",
        "ports": [
            {"port": 8000, "state": "open"},
            invalid_port
        ]
    }

    report = build_scan_report("recon", scan_result)

    assert report["summary"] is None
    assert report["data"] == scan_result


def test_service_error_on_open_port():
    scan_result = {
        "target": "127.0.0.1",
        "ports": [
            {
                "port": 8000,
                "state": "open",
                "error": "Service identification failed"
            },
            {
                "port": 8001,
                "state": "Connection Failed"
            }
        ]
    }

    report = build_scan_report("recon", scan_result)

    assert report["summary"] == {
        "total_ports": 2,
        "open_ports": 1,
        "connection_failed_ports": 1,
        "service_errors": 1
    }


# --------------------------------------------------
# Invalid web security evidence
# --------------------------------------------------

@pytest.mark.parametrize(
    "invalid_finding",
    [
        None,
        "invalid",
        {},
        {"status": None},
        {"status": "unknown"}
    ]
)
def test_malformed_finding_summary_unavailable(invalid_finding):
    scan_result = {
        "target": "127.0.0.1",
        "findings": [invalid_finding],
        "validation": {
            "validated_findings": []
        }
    }

    report = build_scan_report("web", scan_result)

    assert report["summary"] is None
    assert report["data"] == scan_result


@pytest.mark.parametrize(
    "invalid_validation",
    [
        None,
        {},
        {"validated_findings": None},
        {"validated_findings": "invalid"},
        {
            "validated_findings": [],
            "error": "Validation failed"
        }
    ]
)
def test_invalid_validation_summary_unavailable(
    invalid_validation
):
    scan_result = {
        "target": "127.0.0.1",
        "findings": [],
        "validation": invalid_validation
    }

    report = build_scan_report("web", scan_result)

    assert report["summary"] is None
    assert report["data"] == scan_result


@pytest.mark.parametrize(
    "invalid_item",
    [
        None,
        "invalid",
        {},
        {"validation_status": None},
        {"validation_status": "unknown"}
    ]
)
def test_malformed_validation_item_summary_unavailable(
    invalid_item
):
    scan_result = {
        "target": "127.0.0.1",
        "findings": [
            {
                "header": "Content-Security-Policy",
                "status": "missing"
            }
        ],
        "validation": {
            "validated_findings": [invalid_item]
        }
    }

    report = build_scan_report("web", scan_result)

    assert report["summary"] is None
    assert report["data"] == scan_result

# --------------------------------------------------
# Reporting Task 3 - JSON Export Tests
# --------------------------------------------------

@pytest.fixture
def sample_export_report():
    scan_result = {
        "target": "127.0.0.1",
        "ports": [
            {
                "port": 8000,
                "state": "open",
                "service": {
                    "name": "HTTP",
                    "status": 200
                }
            },
            {
                "port": 8001,
                "state": "Connection Failed",
                "service": None
            }
        ]
    }

    return build_scan_report("recon", scan_result)


# --------------------------------------------------
# Successful JSON file creation and reading
# --------------------------------------------------

def test_json_export(tmp_path, sample_export_report):
    output_path = tmp_path / "report.json"

    saved_path = export_report_json(
        sample_export_report,
        output_path
    )

    assert saved_path == output_path
    assert output_path.is_file()

    with output_path.open("r", encoding="utf-8") as file:
        saved_report = json.load(file)

    assert saved_report == sample_export_report


# --------------------------------------------------
# Preserve summary and nested web evidence
# --------------------------------------------------

def test_json_export_preserves_web_summary(tmp_path):
    scan_result = {
        "target": "127.0.0.1",
        "port": 8000,
        "protocol": "http",
        "findings": [
            {
                "header": "Content-Security-Policy",
                "status": "missing",
                "observed_value": None,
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

    report = build_scan_report("web", scan_result)

    output_path = tmp_path / "web_report.json"
    export_report_json(report, output_path)

    with output_path.open("r", encoding="utf-8") as file:
        saved_report = json.load(file)

    assert saved_report["summary"] == {
        "total_findings": 1,
        "missing": 1,
        "review": 0,
        "supported": 1,
        "contradicted": 0,
        "inconclusive": 0
    }

    assert saved_report["data"] == scan_result
    assert saved_report == report


# --------------------------------------------------
# Missing parent directory creation
# --------------------------------------------------

def test_json_export_creates_parent_directories(
    tmp_path,
    sample_export_report
):
    output_path = (
        tmp_path
        / "nested"
        / "reports"
        / "zephyr_recon.json"
    )

    assert not output_path.parent.exists()

    saved_path = export_report_json(
        sample_export_report,
        str(output_path)
    )

    assert saved_path == output_path
    assert isinstance(saved_path, Path)
    assert output_path.parent.is_dir()
    assert output_path.is_file()


# --------------------------------------------------
# Existing files must not be overwritten
# --------------------------------------------------

def test_json_export_refuses_overwrite(
    tmp_path,
    sample_export_report
):
    output_path = tmp_path / "existing.json"

    original_content = "Original file content"
    output_path.write_text(
        original_content,
        encoding="utf-8"
    )

    with pytest.raises(FileExistsError):
        export_report_json(
            sample_export_report,
            output_path
        )

    assert (
        output_path.read_text(encoding="utf-8")
        == original_content
    )


# --------------------------------------------------
# Invalid output paths
# --------------------------------------------------

@pytest.mark.parametrize(
    "invalid_path",
    [
        None,
        "",
        "   ",
        123,
        [],
        {},
        Path(".")
    ]
)
def test_json_export_invalid_path(
    tmp_path,
    sample_export_report,
    invalid_path
):
    with pytest.raises(ValueError):
        export_report_json(
            sample_export_report,
            invalid_path
        )


# --------------------------------------------------
# Invalid report types
# --------------------------------------------------

@pytest.mark.parametrize(
    "invalid_report",
    [
        None,
        [],
        "not a report",
        123
    ]
)
def test_json_export_invalid_report(
    tmp_path,
    invalid_report
):
    output_path = tmp_path / "invalid.json"

    with pytest.raises(ValueError):
        export_report_json(
            invalid_report,
            output_path
        )

    assert not output_path.exists()


# --------------------------------------------------
# Reports missing required fields
# --------------------------------------------------

@pytest.mark.parametrize(
    "missing_field",
    [
        "schema_version",
        "module",
        "target",
        "scan_status",
        "summary",
        "data"
    ]
)
def test_json_export_missing_required_field(
    tmp_path,
    sample_export_report,
    missing_field
):
    invalid_report = sample_export_report.copy()

    invalid_report.pop(missing_field)

    output_path = tmp_path / "incomplete.json"

    with pytest.raises(ValueError):
        export_report_json(
            invalid_report,
            output_path
        )

    assert not output_path.exists()


# --------------------------------------------------
# Unserializable data must not create a file
# --------------------------------------------------

def test_json_export_unserializable_data(
    tmp_path,
    sample_export_report
):
    sample_export_report["data"]["invalid"] = {
        8000,
        8001
    }

    output_path = (
        tmp_path
        / "new_directory"
        / "invalid.json"
    )

    with pytest.raises(TypeError):
        export_report_json(
            sample_export_report,
            output_path
        )

    assert not output_path.exists()
    assert not output_path.parent.exists()


# --------------------------------------------------
# Failed scan summary must export as JSON null
# --------------------------------------------------

def test_json_export_failed_scan(tmp_path):
    scan_result = {
        "target": "127.0.0.1",
        "port": 8000,
        "protocol": "http",
        "error": "HTTP request failed: Connection refused"
    }

    report = build_scan_report("web", scan_result)

    output_path = tmp_path / "failed_web.json"

    export_report_json(report, output_path)

    with output_path.open("r", encoding="utf-8") as file:
        saved_report = json.load(file)

    assert saved_report["scan_status"] == "failed"
    assert saved_report["summary"] is None
    assert saved_report["data"]["error"] == scan_result["error"]


# --------------------------------------------------
# UTF-8 and readable indentation
# --------------------------------------------------

def test_json_export_utf8_and_formatting(
    tmp_path,
    sample_export_report
):
    sample_export_report["data"]["note"] = (
        "Café security report"
    )

    output_path = tmp_path / "unicode.json"

    export_report_json(
        sample_export_report,
        output_path
    )

    text = output_path.read_text(encoding="utf-8")

    assert "Café security report" in text
    assert '\n    "schema_version"' in text

    with output_path.open("r", encoding="utf-8") as file:
        saved_report = json.load(file)

    assert saved_report == sample_export_report