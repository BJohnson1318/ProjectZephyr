from unittest.mock import MagicMock
import pytest

from modules import web_security
from modules.web_security import (
    analyze_security_headers,
    assess_security_header_values,
    build_web_findings,
)


def test_present_security_header():
    headers = {"Content-Security-Policy": "default-src 'self'"}

    result = analyze_security_headers(headers)

    assert result["present"]["Content-Security-Policy"] == "default-src 'self'"
    assert "Content-Security-Policy" not in result["missing"]


def test_missing_security_header():
    result = analyze_security_headers({})

    assert "Content-Security-Policy" in result["missing"]
    assert "Content-Security-Policy" not in result["present"]


def test_case_insensitive_headers():
    headers = {"content-security-policy": "default-src 'self'"}

    result = analyze_security_headers(headers)

    assert result["present"]["Content-Security-Policy"] == "default-src 'self'"
    assert "Content-Security-Policy" not in result["missing"]


def test_empty_header_value():
    headers = {"Content-Security-Policy": "   "}

    result = analyze_security_headers(headers)

    assert "Content-Security-Policy" in result["missing"]
    assert "Content-Security-Policy" not in result["present"]


def test_hsts_https_only():
    headers = {"Strict-Transport-Security": "max-age=31536000"}

    http_result = analyze_security_headers(headers, use_https=False)
    https_result = analyze_security_headers(headers, use_https=True)
    https_missing = analyze_security_headers({}, use_https=True)

    assert "Strict-Transport-Security" not in http_result["present"]
    assert "Strict-Transport-Security" not in http_result["missing"]
    assert https_result["present"]["Strict-Transport-Security"] == "max-age=31536000"
    assert "Strict-Transport-Security" in https_missing["missing"]


def test_header_assessment():
    headers = {
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "unsafe-url",
    }

    analysis = analyze_security_headers(headers)
    assessments = assess_security_header_values(analysis)

    assert assessments["X-Content-Type-Options"]["status"] == "pass"
    assert assessments["Referrer-Policy"]["status"] == "review"


def test_build_missing_finding():
    web_result = {
        "security_headers": {
            "present": {},
            "missing": ["Content-Security-Policy"],
        },
        "assessments": {},
    }

    findings = build_web_findings(web_result)

    assert findings == [
        {
            "header": "Content-Security-Policy",
            "status": "missing",
            "observed_value": None,
            "reason": "Header was not provided",
        }
    ]


def test_build_review_finding():
    web_result = {
        "security_headers": {
                        "present": {"X-Content-Type-Options": "enabled"},
            "missing": [],
        },
        "assessments": {
            "X-Content-Type-Options": {
                "status": "review",
                "reason": "Expected nosniff",
            }
        },
    }

    findings = build_web_findings(web_result)

    assert findings == [
        {
            "header": "X-Content-Type-Options",
            "status": "review",
            "observed_value": "enabled",
            "reason": "Expected nosniff",
        }
    ]


def test_build_passing_header_has_no_finding():
    web_result = {
        "security_headers": {
            "present": {"X-Content-Type-Options": "nosniff"},
            "missing": [],
        },
        "assessments": {
            "X-Content-Type-Options": {
                "status": "pass",
                "reason": "nosniff is configured",
            }
        },
    }

    assert build_web_findings(web_result) == []


def test_missing_assessment_does_not_duplicate_finding():
    web_result = {
        "security_headers": {
            "present": {},
            "missing": ["Referrer-Policy"],
        },
        "assessments": {
            "Referrer-Policy": {
                "status": "missing",
                "reason": "Header was not provided",
            }
        },
    }

    findings = build_web_findings(web_result)

    assert len(findings) == 1
    assert findings[0]["header"] == "Referrer-Policy"
    assert findings[0]["status"] == "missing"


def test_build_no_findings():
    web_result = {
        "security_headers": {"present": {}, "missing": []},
        "assessments": {},
    }

    assert build_web_findings(web_result) == []



def test_mocked_http_connection(monkeypatch):
    response = MagicMock()
    response.status = 200
    response.getheaders.return_value = [
        ("Content-Security-Policy", "default-src 'self'"),
        ("X-Content-Type-Options", "nosniff"),
    ]

    connection = MagicMock()
    connection.getresponse.return_value = response

    fake_constructor = MagicMock(return_value=connection)

    monkeypatch.setattr(
        web_security.http.client,
        "HTTPConnection",
        fake_constructor,
    )

    result = web_security.check_web_security("127.0.0.1", 8000)

    # Verify general HTTP information
    assert result["target"] == "127.0.0.1"
    assert result["port"] == 8000
    assert result["protocol"] == "http"
    assert result["status"] == 200

    # Verify security header analysis
    assert (
        result["security_headers"]["present"]["Content-Security-Policy"]
        == "default-src 'self'"
    )

    assert (
        result["security_headers"]["present"]["X-Content-Type-Options"]
        == "nosniff"
    )

    assert "X-Frame-Options" in result["security_headers"]["missing"]

    # Verify header assessments
    assert (
        result["assessments"]["X-Content-Type-Options"]["status"]
        == "pass"
    )

    assert (
        result["assessments"]["Referrer-Policy"]["status"]
        == "missing"
    )

    # Verify generated findings
    assert "findings" in result

    assert any(
        finding["header"] == "Referrer-Policy"
        and finding["status"] == "missing"
        for finding in result["findings"]
    )

    assert not any(
        finding["header"] == "X-Content-Type-Options"
        for finding in result["findings"]
    )

    assert "validation" in result

    validated = result["validation"]["validated_findings"]

    assert isinstance(validated, list)
    assert len(validated) > 0

    assert any(
        item["header"] == "Referrer-Policy"
        and item["finding_status"] == "missing"
        and item["validation_status"] == "supported"
        for item in validated
    )

    assert "error" not in result["validation"]

    fake_constructor.assert_called_once_with(
        "127.0.0.1", 8000, timeout=2
    )

    connection.request.assert_called_once_with("HEAD", "/")
    connection.getresponse.assert_called_once_with()
    response.getheaders.assert_called_once_with()
    connection.close.assert_called_once_with()




def test_mocked_http_review_finding(monkeypatch):
    response = MagicMock()
    response.status = 200
    response.getheaders.return_value = [
        ("X-Content-Type-Options", "enabled"),
    ]

    connection = MagicMock()
    connection.getresponse.return_value = response

    monkeypatch.setattr(
        web_security.http.client,
        "HTTPConnection",
        MagicMock(return_value=connection),
    )

    result = web_security.check_web_security("127.0.0.1", 8000)

    # Verify assessment identifies a value for review
    assert (
        result["assessments"]["X-Content-Type-Options"]["status"]
        == "review"
    )

    # Verify the review finding is generated
    review_findings = [
        finding
        for finding in result["findings"]
        if finding["header"] == "X-Content-Type-Options"
    ]

    assert len(review_findings) == 1
    assert review_findings[0]["status"] == "review"
    assert review_findings[0]["observed_value"] == "enabled"

    assert "validation" in result

    validated = result["validation"]["validated_findings"]

    assert any(
        item["header"] == "X-Content-Type-Options"
        and item["finding_status"] == "review"
        and item["validation_status"] == "supported"
        for item in validated
    )

    assert "error" not in result["validation"]

    connection.request.assert_called_once_with("HEAD", "/")
    connection.close.assert_called_once_with()




def test_failed_http_request_has_no_findings(monkeypatch):
    connection = MagicMock()
    connection.request.side_effect = ConnectionRefusedError("refused")

    fake_constructor = MagicMock(return_value=connection)

    monkeypatch.setattr(
        web_security.http.client,
        "HTTPConnection",
        fake_constructor,
    )

    result = web_security.check_web_security("127.0.0.1", 8000)

    # Verify the HTTP error is reported
    assert "error" in result

    # Verify no scan findings or assessments are generated
    assert "findings" not in result
    assert "assessments" not in result

    assert "validation" not in result

    connection.close.assert_called_once()

# --------------------------------------------------
# Authorized Scope - Web Security
# --------------------------------------------------

@pytest.mark.parametrize(
    "use_https",
    [False, True]
)
def test_web_scan_accepts_authorized_scope(
    monkeypatch,
    use_https
):
    scope = ["192.168.56.10/32"]

    response = MagicMock()
    response.status = 200
    response.getheaders.return_value = []

    connection = MagicMock()
    connection.getresponse.return_value = response

    constructor = MagicMock(return_value=connection)

    connection_name = (
        "HTTPSConnection"
        if use_https
        else "HTTPConnection"
    )

    monkeypatch.setattr(
        web_security.http.client,
        connection_name,
        constructor
    )

    result = web_security.check_web_security(
        "192.168.56.10",
        8000,
        use_https=use_https,
        allowed_networks=scope
    )

    assert result["target"] == "192.168.56.10"
    assert result["status"] == 200
    assert result["protocol"] == (
        "https" if use_https else "http"
    )

    constructor.assert_called_once_with(
        "192.168.56.10",
        8000,
        timeout=2
    )

    connection.request.assert_called_once_with(
        "HEAD",
        "/"
    )

    connection.close.assert_called_once()


# --------------------------------------------------
# Unauthorized web targets never create connections
# --------------------------------------------------

@pytest.mark.parametrize(
    "target,scope",
    [
        ("192.168.56.10", None),
        (
            "192.168.56.11",
            ["192.168.56.10/32"]
        ),
        (
            "192.168.56.10",
            ["192.168.56.0/24"]
        ),
        (
            "8.8.8.8",
            ["8.8.8.8/32"]
        )
    ]
)
def test_web_rejects_unauthorized_scope(
    monkeypatch,
    target,
    scope
):
    constructor = MagicMock()

    monkeypatch.setattr(
        web_security.http.client,
        "HTTPConnection",
        constructor
    )

    with pytest.raises(ValueError):
        web_security.check_web_security(
            target,
            8000,
            allowed_networks=scope
        )

    constructor.assert_not_called()
