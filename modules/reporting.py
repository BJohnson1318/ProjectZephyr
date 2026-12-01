from copy import deepcopy


# --------------------------------------------------
# Reconnaissance scan summary
# --------------------------------------------------

def summarize_recon(scan_result):
    ports = scan_result.get("ports", [])

    if not isinstance(ports, list):
        ports = []

    summary = {
        "total_ports": len(ports),

        "open_ports": sum(
            1 for port in ports
            if isinstance(port, dict)
            and port.get("state") == "open"
        ),

        "closed_ports": sum(
            1 for port in ports
            if isinstance(port, dict)
            and port.get("state") == "closed"
        ),

        "failed_connections": sum(
            1 for port in ports
            if isinstance(port, dict)
            and port.get("state") == "Connection Failed"
        )
    }

    return summary


# --------------------------------------------------
# Web security scan summary
# --------------------------------------------------

def summarize_web(scan_result):
    findings = scan_result.get("findings", [])

    if not isinstance(findings, list):
        findings = []

    validation = scan_result.get("validation", {})

    if not isinstance(validation, dict):
        validation = {}

    validated_findings = validation.get("validated_findings", [])

    if not isinstance(validated_findings, list):
        validated_findings = []

    summary = {
        "total_findings": len(findings),

        "missing": sum(
            1 for finding in findings
            if isinstance(finding, dict)
            and finding.get("status") == "missing"
        ),

        "review": sum(
            1 for finding in findings
            if isinstance(finding, dict)
            and finding.get("status") == "review"
        ),

        "supported": sum(
            1 for item in validated_findings
            if isinstance(item, dict)
            and item.get("validation_status") == "supported"
        ),

        "contradicted": sum(
            1 for item in validated_findings
            if isinstance(item, dict)
            and item.get("validation_status") == "contradicted"
        ),

        "inconclusive": sum(
            1 for item in validated_findings
            if isinstance(item, dict)
            and item.get("validation_status") == "inconclusive"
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

    # Build a summary only when the scan completed.
    if scan_status == "failed":
        summary = {}

    elif module == "recon":
        summary = summarize_recon(scan_result)

    else:
        summary = summarize_web(scan_result)

    # Construct the standardized report.
    report = {
        "schema_version": "1.0",
        "module": module,
        "target": target,
        "scan_status": scan_status,
        "summary": summary,
        "data": deepcopy(scan_result)
    }

    return report
