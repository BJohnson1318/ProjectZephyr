
import pytest

from modules.reporting import build_scan_report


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

    assert set(report) == {
        "schema_version",
        "module",
        "target",
        "scan_status",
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
    assert report["data"] == scan_result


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
    assert report["scan_status"] == "failed"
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
