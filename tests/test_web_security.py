from unittest.mock import MagicMock

from modules import web_security
from modules.web_security import analyze_security_headers, assess_security_header_values, build_web_findings


def test_present_security_header():
    headers = {
        "Content-Security-Policy": "default-src 'self'"
    }

    result = analyze_security_headers(headers)

    assert result["present"]["Content-Security-Policy"] == "default-src 'self'"
    assert "Content-Security-Policy" not in result["missing"]


def test_missing_security_header():
    result = analyze_security_headers({})

    assert "Content-Security-Policy" in result["missing"]
    assert "Content-Security-Policy" not in result["present"]


def test_case_insensitive_headers():
    headers = {
        "content-security-policy": "default-src 'self'"
    }

    result = analyze_security_headers(headers)

    assert result["present"]["Content-Security-Policy"] == "default-src 'self'"
    assert "Content-Security-Policy" not in result["missing"]


def test_empty_header_value():
    headers = {
        "Content-Security-Policy": "   "
    }

    result = analyze_security_headers(headers)

    assert "Content-Security-Policy" in result["missing"]
    assert "Content-Security-Policy" not in result["present"]


def test_hsts_https_only():
    headers = {
        "Strict-Transport-Security": "max-age=31536000"
    }

    http_result = analyze_security_headers(headers, use_https=False)
    https_result = analyze_security_headers(headers, use_https=True)
    https_missing = analyze_security_headers({}, use_https=True)

    assert "Strict-Transport-Security" not in http_result["present"]
    assert "Strict-Transport-Security" not in http_result["missing"]
    assert https_result["present"]["Strict-Transport-Security"] == "max-age=31536000"
    assert "Strict-Transport-Security" in https_missing["missing"]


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

    assert result["target"] == "127.0.0.1"
    assert result["port"] == 8000
    assert result["protocol"] == "http"
    assert result["status"] == 200
    assert result["security_headers"]["present"]["Content-Security-Policy"] == "default-src 'self'"
    assert result["security_headers"]["present"]["X-Content-Type-Options"] == "nosniff"
    assert "X-Frame-Options" in result["security_headers"]["missing"]
    assert result["assessments"]["X-Content-Type-Options"]["status"] == "pass"
    assert result["assessments"]["Referrer-Policy"]["status"] == "missing"

    fake_constructor.assert_called_once_with("127.0.0.1", 8000, timeout=2)
    connection.request.assert_called_once_with("HEAD", "/")
    connection.getresponse.assert_called_once_with()

def test_build_missing_finding():
    web_result = {
        "security_headers": {
            "present": {},
            "missing": ["Content-Security-Policy"]
        },
        "assessments": {}
    }

    findings = build_web_findings(web_result)

    assert len(findings) == 1
    assert findings[0]["header"] == "Content-Security-Policy"
    assert findings[0]["status"] == "missing"