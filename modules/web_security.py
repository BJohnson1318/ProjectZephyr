import http.client
from modules.target import validate_target


# Header names are stored in lowercase so lookups are case-insensitive.
RECOMMENDED_HEADERS = {
    "content-security-policy": "Content-Security-Policy",
    "x-content-type-options": "X-Content-Type-Options",
    "x-frame-options": "X-Frame-Options",
    "referrer-policy": "Referrer-Policy",
    "permissions-policy": "Permissions-Policy",
}


def analyze_security_headers(headers, *, use_https=False):
    """Report which common security headers are present or missing.

    ``headers`` can be a dictionary or a sequence of (name, value) pairs,
    such as the result of ``HTTPResponse.getheaders()``.
    This function performs no network operations.
    """
    pairs = headers.items() if hasattr(headers, "items") else headers
    normalized = {
        str(name).strip().lower(): str(value).strip()
        for name, value in pairs
        if value is not None
    }

    expected = dict(RECOMMENDED_HEADERS)
    if use_https:
        expected["strict-transport-security"] = "Strict-Transport-Security"

    present = {}
    missing = []
    for key, display_name in expected.items():
        value = normalized.get(key, "")
        if value:
            present[display_name] = value
        else:
            missing.append(display_name)

    return {"present": present, "missing": missing}


def assess_security_header_values(header_analysis):
    """Assess selected security-header values without making network requests.

    Input is the dictionary returned by analyze_security_headers(). A "review"
    result means manual evaluation is useful, not that a vulnerability is proven.
    """
    present = header_analysis.get("present", {})
    assessments = {}

    content_type = present.get("X-Content-Type-Options")
    if content_type is None or not str(content_type).strip():
        assessments["X-Content-Type-Options"] = {
            "status": "missing",
            "reason": "Header was not provided",
        }
    elif str(content_type).strip().lower() == "nosniff":
        assessments["X-Content-Type-Options"] = {
            "status": "pass",
            "reason": "nosniff is configured",
        }
    else:
        assessments["X-Content-Type-Options"] = {
            "status": "review",
            "reason": "Expected nosniff; check the header value",
        }

    referrer = present.get("Referrer-Policy")
    if referrer is None or not str(referrer).strip():
        assessments["Referrer-Policy"] = {
            "status": "missing",
            "reason": "Header was not provided",
        }
    else:
        # A comma-separated list provides fallbacks. Browsers use the last
        # recognized policy, so don't just check whether a good value appears.
        valid_policies = {
            "no-referrer", "no-referrer-when-downgrade", "origin",
            "origin-when-cross-origin", "same-origin", "strict-origin",
            "strict-origin-when-cross-origin", "unsafe-url",
        }
        supplied = [
            part.strip().lower()
            for part in str(referrer).split(",")
        ]
        effective = next(
            (policy for policy in reversed(supplied) if policy in valid_policies),
            None,
        )

        if effective in {"no-referrer", "strict-origin-when-cross-origin"}:
            assessments["Referrer-Policy"] = {
                "status": "pass",
                "reason": f"{effective} is configured",
            }
        elif effective == "unsafe-url":
            assessments["Referrer-Policy"] = {
                "status": "review",
                "reason": "unsafe-url may expose referrer information",
            }
        else:
            assessments["Referrer-Policy"] = {
                "status": "review",
                "reason": "Policy needs manual evaluation; other values may be legitimate",
            }

    return assessments


def check_web_security(target, port, *, use_https=False):
    """Fetch HTTP response headers and evaluate common security headers.

    Returns a result dictionary. Input validation errors raise ValueError;
    connection/protocol failures return a dictionary with an 'error' key.
    """
    valid_target = str(validate_target(target))

    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("Port must be an integer between 1 and 65535")

    if type(use_https) is not bool:
        raise ValueError("use_https must be True or False")

    protocol = "https" if use_https else "http"
    result = {"target": valid_target, "port": port, "protocol": protocol}
    connection = None

    try:
        connection_type = (
            http.client.HTTPSConnection if use_https else http.client.HTTPConnection
        )
        connection = connection_type(valid_target, port, timeout=2)
        connection.request("HEAD", "/")
        response = connection.getresponse()
        result["status"] = response.status
        header_analysis = analyze_security_headers(
            response.getheaders(), use_https=use_https
        )
        assessments = assess_security_header_values(header_analysis)
        result["security_headers"] = header_analysis
        result["assessments"] = assessments
        result["findings"] = build_web_findings(result)

    except (OSError, http.client.HTTPException) as error:
        result["error"] = f"HTTP request failed: {error}"
    finally:
        if connection is not None:
            connection.close()

    return result

def build_web_findings(web_result):
    security_headers = web_result["security_headers"]

    present_headers = security_headers["present"]
    missing_headers = security_headers["missing"]

    assessments = web_result["assessments"]

    findings = []

    for header in missing_headers:
        finding = {
            "header" : header,
            "status" : "missing",
            "observed_value" : None,
            "reason" : "Header was not provided"
        }
        findings.append(finding)

    for header, assessment in assessments.items():
        if assessment["status"] == "review":
            observed_value = present_headers.get(header)

            finding = {
                "header" : header,
                "status" : "review",
                "observed_value" : observed_value,
                "reason" : assessment.get("reason")
            }

            findings.append(finding)
    return findings


def validate_web_finding(finding, web_result):
    header = finding.get("header")
    status = finding.get("status")

    validation = {
        "header": header,
        "finding_status": status,
        "validation_status": "inconclusive",
        "reason": "Insufficient evidence"
    }

    security_headers = web_result.get("security_headers")

    if not header or not status or not isinstance(security_headers, dict):
        return validation

    present_headers = security_headers.get("present")
    missing_headers = security_headers.get("missing")
    assessments = web_result.get("assessments", {})

    if not isinstance(present_headers, dict) or not isinstance(missing_headers, list):
        return validation

    if status == "missing":

        if "observed_value" not in finding:
            return validation

        if (
            header in missing_headers
            and header not in present_headers
            and finding.get("observed_value") is None
        ):
            validation["validation_status"] = "supported"
            validation["reason"] = "Missing header confirmed"
        else:
            validation["validation_status"] = "contradicted"
            validation["reason"] = "Finding does not match header evidence"

        return validation

    elif status == "review":

        observed_value = present_headers.get(header)
        assessment = assessments.get(header)

        if (
            header not in present_headers
            or not isinstance(assessment, dict)
            or "observed_value" not in finding
            or "reason" not in finding
            or "reason" not in assessment
            or "status" not in assessment
        ):
            return validation

        if (
            observed_value == finding.get("observed_value")
            and assessment.get("status") == "review"
            and assessment.get("reason") == finding.get("reason")
        ):
            validation["validation_status"] = "supported"
            validation["reason"] = "Review finding confirmed"
        else:
            validation["validation_status"] = "contradicted"
            validation["reason"] = "Finding does not match assessment evidence"

        return validation

    else:
        return validation
