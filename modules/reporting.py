import json
from copy import deepcopy
from pathlib import Path

# --------------------------------------------------
# Reconnaissance scan summary
# --------------------------------------------------

def summarize_recon(scan_result):
    if not isinstance(scan_result, dict):
        return None

    ports = scan_result.get("ports")

    # Missing or invalid port data is not an empty scan.
    if not isinstance(ports, list):
        return None

    valid_states = {
        "open",
        "Connection Failed",
        "closed"
    }

    # Reject malformed port entries rather than skipping them.
    for port in ports:
        if not isinstance(port, dict):
            return None

        state = port.get("state")

        if not isinstance(state, str):
            return None

        if state not in valid_states:
            return None

    summary = {
        "total_ports": len(ports),

        "open_ports": sum(
            1 for port in ports
            if port["state"] == "open"
        ),

        "connection_failed_ports": sum(
            1 for port in ports
            if port["state"] == "Connection Failed"
        ),

        "service_errors": sum(
            1 for port in ports
            if "error" in port
        )
    }

    return summary


# --------------------------------------------------
# Web security scan summary
# --------------------------------------------------

def summarize_web(scan_result):
    if not isinstance(scan_result, dict):
        return None

    findings = scan_result.get("findings")
    validation = scan_result.get("validation")

    # Both findings and validation data are required.
    if not isinstance(findings, list):
        return None

    if not isinstance(validation, dict):
        return None

    # A validation error makes its summary unreliable.
    if "error" in validation:
        return None

    validated_findings = validation.get(
        "validated_findings"
    )

    if not isinstance(validated_findings, list):
        return None

    valid_finding_statuses = {
        "missing",
        "review"
    }

    valid_validation_statuses = {
        "supported",
        "contradicted",
        "inconclusive"
    }

    # Do not silently ignore malformed findings.
    for finding in findings:
        if not isinstance(finding, dict):
            return None

        status = finding.get("status")

        if (
            not isinstance(status, str)
            or status not in valid_finding_statuses
        ):
            return None

    # Do not silently ignore malformed validations.
    for item in validated_findings:
        if not isinstance(item, dict):
            return None

        status = item.get("validation_status")

        if (
            not isinstance(status, str)
            or status not in valid_validation_statuses
        ):
            return None

    summary = {
        "total_findings": len(findings),

        "missing": sum(
            1 for finding in findings
            if finding["status"] == "missing"
        ),

        "review": sum(
            1 for finding in findings
            if finding["status"] == "review"
        ),

        "supported": sum(
            1 for item in validated_findings
            if item["validation_status"] == "supported"
        ),

        "contradicted": sum(
            1 for item in validated_findings
            if item["validation_status"] == "contradicted"
        ),

        "inconclusive": sum(
            1 for item in validated_findings
            if item["validation_status"] == "inconclusive"
        )
    }

    return summary


# --------------------------------------------------
# Standardized scan report
# --------------------------------------------------

def build_scan_report(module, scan_result):
    supported_modules = ["recon", "web"]

    # Validate the scanning module.
    if module not in supported_modules:
        raise ValueError("Unsupported scanning module")

    # Validate the scan result.
    if not isinstance(scan_result, dict):
        raise ValueError("Scan result must be a dictionary")

    # Retrieve and validate the target.
    target = scan_result.get("target")

    if not isinstance(target, str) or not target.strip():
        raise ValueError("Scan result must contain a valid target")

    # Determine the overall scan status.
    if "error" in scan_result:
        scan_status = "failed"
    else:
        scan_status = "completed"

    # Failed scans cannot produce reliable summaries.
    if scan_status == "failed":
        summary = None

    elif module == "recon":
        summary = summarize_recon(scan_result)

    else:
        summary = summarize_web(scan_result)

    # Preserve the original results without modifying them.
    report = {
        "schema_version": "1.0",
        "module": module,
        "target": target,
        "scan_status": scan_status,
        "summary": summary,
        "data": deepcopy(scan_result)
    }

    return report

# --------------------------------------------------
# Export standardized report to JSON
# --------------------------------------------------

def export_report_json(report, output_path):
    # Verify that the report is a dictionary.
    if not isinstance(report, dict):
        raise ValueError("Report must be a dictionary")

    # Verify that all required report fields exist.
    required_fields = {
        "schema_version",
        "module",
        "target",
        "scan_status",
        "summary",
        "data"
    }

    missing_fields = required_fields - report.keys()

    if missing_fields:
        raise ValueError(
            "Report is missing required fields: "
            + ", ".join(sorted(missing_fields))
        )

    # Verify that the output path is valid and nonempty.
    if (
        not isinstance(output_path, (str, Path))
        or not str(output_path).strip()
    ):
        raise ValueError(
            "Output path must be a nonempty string or Path"
        )

    destination = Path(output_path)

    # Reject directory-only paths.
    if not destination.name:
        raise ValueError(
            "Output path must specify a file"
        )

    # Serialize before creating directories or files.
    # This prevents serialization errors from leaving
    # empty or incomplete output files.
    json_text = json.dumps(
        report,
        indent=4,
        ensure_ascii=False,
        allow_nan=False
    )

    # Create missing parent directories.
    destination.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    # Exclusive creation prevents overwriting files.
    with destination.open("x", encoding="utf-8") as file:
        file.write(json_text)
        file.write("\n")

    # Return the path to the saved report.
    return destination