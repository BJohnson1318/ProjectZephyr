import pytest

from modules.validation import validate_web_finding
from modules.web_security import (
    analyze_security_headers,
    assess_security_header_values,
    build_web_findings
)


# --------------------------------------------------
# Reusable test data
# --------------------------------------------------

@pytest.fixture
def missing_finding():
    return {
        "header": "Content-Security-Policy",
        "status": "missing",
        "observed_value": None,
        "reason": "Header was not provided"
    }


@pytest.fixture
def missing_web_result():
    return {
        "security_headers": {
            "present": {},
            "missing": ["Content-Security-Policy"]
        },
        "assessments": {}
    }


@pytest.fixture
def review_finding():
    return {
        "header": "X-Content-Type-Options",
        "status": "review",
        "observed_value": "enabled",
        "reason": "Expected nosniff; check the header value"
    }


@pytest.fixture
def review_web_result():
    return {
        "security_headers": {
            "present": {
                "X-Content-Type-Options": "enabled"
            },
            "missing": []
        },
        "assessments": {
            "X-Content-Type-Options": {
                "status": "review",
                "reason": "Expected nosniff; check the header value"
            }
        }
    }


def assert_validation(result, header, finding_status, expected):
    assert isinstance(result, dict)
    assert result["header"] == header
    assert result["finding_status"] == finding_status
    assert result["validation_status"] == expected
    assert isinstance(result["reason"], str)
    assert result["reason"]


# --------------------------------------------------
# Missing header validation
# --------------------------------------------------

def test_missing_finding_supported(
    missing_finding, missing_web_result
):
    result = validate_web_finding(
        missing_finding, missing_web_result
    )

    assert_validation(
        result,
        "Content-Security-Policy",
        "missing",
        "supported"
    )


@pytest.mark.parametrize(
    "present, missing, observed_value",
    [
        (
            {"Content-Security-Policy": "default-src 'self'"},
            [],
            None
        ),
        (
            {"Content-Security-Policy": "default-src 'self'"},
            ["Content-Security-Policy"],
            None
        ),
        (
            {},
            [],
            None
        ),
        (
            {},
            ["Content-Security-Policy"],
            "unexpected value"
        )
    ]
)
def test_missing_finding_contradicted(
    missing_finding,
    missing_web_result,
    present,
    missing,
    observed_value
):
    missing_web_result["security_headers"]["present"] = present
    missing_web_result["security_headers"]["missing"] = missing

    missing_finding["observed_value"] = observed_value

    result = validate_web_finding(
        missing_finding, missing_web_result
    )

    assert result["validation_status"] == "contradicted"


def test_missing_finding_without_observed_value(
    missing_finding, missing_web_result
):
    missing_finding.pop("observed_value")

    result = validate_web_finding(
        missing_finding, missing_web_result
    )

    assert result["validation_status"] == "inconclusive"


# --------------------------------------------------
# Insufficient evidence
# --------------------------------------------------

def test_no_security_headers(
    missing_finding
):
    web_result = {
        "error": "HTTP request failed"
    }

    result = validate_web_finding(
        missing_finding, web_result
    )

    assert result["validation_status"] == "inconclusive"


@pytest.mark.parametrize(
    "security_headers",
    [
        {"missing": ["Content-Security-Policy"]},
        {"present": {}},
        {
            "present": None,
            "missing": ["Content-Security-Policy"]
        },
        {
            "present": {},
            "missing": None
        }
    ]
)
def test_incomplete_header_evidence(
    missing_finding,
    security_headers
):
    web_result = {
        "security_headers": security_headers
    }

    result = validate_web_finding(
        missing_finding, web_result
    )

    assert result["validation_status"] == "inconclusive"


@pytest.mark.parametrize(
    "missing_field",
    ["header", "status"]
)
def test_missing_required_finding_fields(
    missing_finding,
    missing_web_result,
    missing_field
):
    missing_finding.pop(missing_field)

    result = validate_web_finding(
        missing_finding, missing_web_result
    )

    assert result["validation_status"] == "inconclusive"


# --------------------------------------------------
# Review finding validation
# --------------------------------------------------

def test_review_finding_supported(
    review_finding, review_web_result
):
    result = validate_web_finding(
        review_finding, review_web_result
    )

    assert_validation(
        result,
        "X-Content-Type-Options",
        "review",
        "supported"
    )


@pytest.mark.parametrize(
    "change",
    [
        "observed_value",
        "assessment_status",
        "assessment_reason"
    ]
)
def test_review_finding_contradicted(
    review_finding,
    review_web_result,
    change
):
    if change == "observed_value":
        review_finding["observed_value"] = "nosniff"

    elif change == "assessment_status":
        review_web_result["assessments"][
            "X-Content-Type-Options"
        ]["status"] = "pass"

    elif change == "assessment_reason":
        review_web_result["assessments"][
            "X-Content-Type-Options"
        ]["reason"] = "Different assessment reason"

    result = validate_web_finding(
        review_finding, review_web_result
    )

    assert result["validation_status"] == "contradicted"


def test_review_header_not_present(
    review_finding, review_web_result
):
    review_web_result["security_headers"]["present"] = {}

    result = validate_web_finding(
        review_finding, review_web_result
    )

    assert result["validation_status"] == "inconclusive"


def test_review_assessment_missing(
    review_finding, review_web_result
):
    review_web_result["assessments"] = {}

    result = validate_web_finding(
        review_finding, review_web_result
    )

    assert result["validation_status"] == "inconclusive"


@pytest.mark.parametrize(
    "missing_field",
    ["observed_value", "reason"]
)
def test_review_finding_incomplete(
    review_finding,
    review_web_result,
    missing_field
):
    review_finding.pop(missing_field)

    result = validate_web_finding(
        review_finding, review_web_result
    )

    assert result["validation_status"] == "inconclusive"


@pytest.mark.parametrize(
    "missing_field",
    ["status", "reason"]
)
def test_review_assessment_incomplete(
    review_finding,
    review_web_result,
    missing_field
):
    review_web_result["assessments"][
        "X-Content-Type-Options"
    ].pop(missing_field)

    result = validate_web_finding(
        review_finding, review_web_result
    )

    assert result["validation_status"] == "inconclusive"


def test_invalid_assessment_structure(
    review_finding, review_web_result
):
    review_web_result["assessments"][
        "X-Content-Type-Options"
    ] = "review"

    result = validate_web_finding(
        review_finding, review_web_result
    )

    assert result["validation_status"] == "inconclusive"


# --------------------------------------------------
# Unknown finding statuses
# --------------------------------------------------

@pytest.mark.parametrize(
    "status",
    ["pass", "unknown", None]
)
def test_unknown_finding_status(
    missing_finding,
    missing_web_result,
    status
):
    missing_finding["status"] = status

    result = validate_web_finding(
        missing_finding, missing_web_result
    )

    assert result["validation_status"] == "inconclusive"


# --------------------------------------------------
# Integration with the findings pipeline
# --------------------------------------------------

def test_generated_findings_are_supported():
    headers = {
        "X-Content-Type-Options": "enabled",
        "Referrer-Policy": "unsafe-url"
    }

    analysis = analyze_security_headers(headers)

    assessments = assess_security_header_values(analysis)

    web_result = {
        "security_headers": analysis,
        "assessments": assessments
    }

    findings = build_web_findings(web_result)

    assert len(findings) > 0

    for finding in findings:
        validation = validate_web_finding(
            finding, web_result
        )

        assert validation["validation_status"] == "supported"

def test_none_assessments_returns_inconclusive(
    review_finding,
    review_web_result
):
    review_web_result["assessments"] = None

    result = validate_web_finding(
        review_finding,
        review_web_result
    )

    assert result["validation_status"] == "inconclusive"