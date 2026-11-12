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
        if not isinstance(assessments, dict):
            return validation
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


def validate_web_findings(web_result):
    result = {
        "validated_findings": []
    }

    # Ensure the web result is valid.
    if not isinstance(web_result, dict):
        result["error"] = "Web result data is unavailable"
        return result

    # Preserve HTTP errors without attempting validation.
    if "error" in web_result:
        result["error"] = web_result["error"]
        return result

    # Retrieve the findings list.
    findings = web_result.get("findings")

    if not isinstance(findings, list):
        result["error"] = "Findings data is unavailable or invalid"
        return result

    # Validate every finding using the existing function.
    for index, finding in enumerate(findings):

        if (
            not isinstance(finding, dict)
            or not isinstance(finding.get("header"), (str, type(None)))
            or not isinstance(finding.get("status"), (str, type(None)))
        ):
            validation = {
                "header": None,
                "finding_status": None,
                "validation_status": "inconclusive",
                "reason": f"Malformed finding at index {index}"
            }
        else:
            validation = validate_web_finding(
                finding,
                web_result
            )

        result["validated_findings"].append(validation)

    return result
