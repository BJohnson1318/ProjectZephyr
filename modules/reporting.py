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
        "closed",
        "timeout",
        "error",
        "Connection Failed"  # Legacy saved reports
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
            if port["state"] != "open"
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
    required_fields = {
        "schema_version",
        "module",
        "target",
        "scan_status",
        "summary",
        "data"
    }

    # Validate the report.
    if not isinstance(report, dict):
        raise ValueError("Report must be a dictionary")

    if not required_fields.issubset(report):
        raise ValueError("Report is missing required fields")

    # Validate the output path.
    if not isinstance(output_path, (str, Path)):
        raise ValueError("Output path must be a string or Path")

    if not str(output_path).strip():
        raise ValueError("Output path cannot be empty")

    destination = Path(output_path)

    if not destination.name:
        raise ValueError("Output path must specify a file")

    # Serialize BEFORE creating a file.
    json_content = json.dumps(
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

    # "x" mode refuses to overwrite existing files.
    with destination.open("x", encoding="utf-8") as file:
        file.write(json_content)
        file.write("\n")

    return destination


# --------------------------------------------------
# Format a human-readable scan report
# --------------------------------------------------

def format_report_text(report):
    required_fields = {
        "schema_version",
        "module",
        "target",
        "scan_status",
        "summary",
        "data"
    }

    # Validate the standardized report.
    if not isinstance(report, dict):
        raise ValueError("Report must be a dictionary")

    if not required_fields.issubset(report):
        raise ValueError("Report is missing required fields")

    module = report["module"]
    target = report["target"]
    status = report["scan_status"]
    summary = report["summary"]
    data = report["data"]

    if module not in ("recon", "web"):
        raise ValueError("Unsupported report module")

    if not isinstance(target, str) or not target.strip():
        raise ValueError("Report target is invalid")

    if status not in ("completed", "failed"):
        raise ValueError("Invalid scan status")

    if summary is not None and not isinstance(summary, dict):
        raise ValueError("Invalid report summary")

    if not isinstance(data, dict):
        raise ValueError("Report data must be a dictionary")

    module_names = {
        "recon": "Reconnaissance",
        "web": "Web Security"
    }

    # Build the report as a list of text lines.
    lines = [
        "=" * 40,
        "        PROJECT ZEPHYR REPORT",
        "=" * 40,
        "",
        f"Module: {module_names[module]}",
        f"Target: {target}",
        f"Status: {status.capitalize()}",
        "",
        "SCAN SUMMARY",
        "-" * 40
    ]

    # Display summary information.
    if summary is None:
        lines.append("Summary unavailable.")

    else:
        if module == "recon":
            summary_labels = {
                "total_ports": "Total Ports",
                "open_ports": "Open Ports",
                "connection_failed_ports": "Connection Failed Ports",
                "service_errors": "Service Errors"
            }

        else:
            summary_labels = {
                "total_findings": "Total Findings",
                "missing": "Missing Headers",
                "review": "Review Findings",
                "supported": "Supported",
                "contradicted": "Contradicted",
                "inconclusive": "Inconclusive"
            }

        for key, label in summary_labels.items():
            if key in summary:
                lines.append(f"{label}: {summary[key]}")

    # Display the error for a failed scan.
    if status == "failed":
        lines.extend([
            "",
            "SCAN ERROR",
            "-" * 40,
            f"Error: {data.get('error', 'Unknown scan error')}"
        ])

        return "\n".join(lines) + "\n"

    # ----------------------------------------------
    # Reconnaissance port details
    # ----------------------------------------------

    if module == "recon":
        lines.extend([
            "",
            "PORT DETAILS",
            "-" * 40
        ])

        ports = data.get("ports")

        if not isinstance(ports, list):
            lines.append("Port details unavailable.")

        elif not ports:
            lines.append("No ports were scanned.")

        else:
            for index, port in enumerate(ports):
                if not isinstance(port, dict):
                    lines.append(
                        f"Port entry {index + 1}: Unavailable"
                    )
                    lines.append("")
                    continue

                lines.append(
                    f"Port: {port.get('port', 'Unknown')}"
                )
                # Display the TCP port state.
                lines.append(
                    f"State: {port.get('state', 'Unknown')}"
                )

                # Display TCP connection errors separately
                # from HTTP service-probing errors.
                connection_error = port.get(
                    "connection_error"
                )

                if connection_error is not None:
                    lines.append(
                        f"Connection Error: {connection_error}"
                    )

                service = port.get("service")

                if isinstance(service, dict):
                    if service.get("name") is not None:
                        lines.append(
                            f"Service: {service['name']}"
                        )

                    if service.get("status") is not None:
                        lines.append(
                            f"HTTP Status: {service['status']}"
                        )

                    if service.get("server") is not None:
                        lines.append(
                            f"Server: {service['server']}"
                        )

                if "error" in port:
                    lines.append(
                        f"Service Error: {port['error']}"
                    )

                lines.append("")

    # ----------------------------------------------
    # Web security findings and validation details
    # ----------------------------------------------

    else:
        lines.extend([
            "",
            "FINDING DETAILS",
            "-" * 40
        ])

        if "port" in data:
            lines.append(f"Port: {data['port']}")

        if "protocol" in data:
            lines.append(f"Protocol: {data['protocol']}")

        if "status" in data:
            lines.append(f"HTTP Status: {data['status']}")

        validation = data.get("validation")

        # Validation results are unavailable by default.
        validated_findings = None

        if isinstance(validation, dict):

            # Validation errors take priority over results.
            if "error" in validation:
                lines.append(
                    f"Validation Error: {validation['error']}"
                )

            else:
                # Only use validation results when no error exists.
                candidate = validation.get(
                    "validated_findings"
                )

                if isinstance(candidate, list):
                    validated_findings = candidate

        findings = data.get("findings")

        if not isinstance(findings, list):
            lines.append("Finding details unavailable.")

        elif not findings:
            lines.append("No findings recorded.")

        else:
            for index, finding in enumerate(findings):
                if not isinstance(finding, dict):
                    lines.append(
                        f"Finding entry {index + 1}: Unavailable"
                    )
                    continue

                lines.append("")

                lines.append(
                    f"Header: {finding.get('header', 'Unknown')}"
                )

                finding_status = finding.get(
                    "status", "Unknown"
                )

                lines.append(
                    f"Finding: {str(finding_status).capitalize()}"
                )

                observed_value = finding.get(
                    "observed_value"
                )

                if observed_value is not None:
                    lines.append(
                        f"Observed Value: {observed_value}"
                    )

                # Validations correspond to findings by index.
                validation_item = None

                if (
                    validated_findings is not None
                    and index < len(validated_findings)
                    and isinstance(
                        validated_findings[index], dict
                    )
                ):
                    validation_item = validated_findings[index]

                if validation_item is not None:
                    validation_status = validation_item.get(
                        "validation_status"
                    )

                    if isinstance(validation_status, str):
                        lines.append(
                            "Validation: "
                            + validation_status.capitalize()
                        )
                    else:
                        lines.append("Validation: Unavailable")

                    reason = validation_item.get("reason")

                    if reason is not None:
                        lines.append(f"Reason: {reason}")
                    else:
                        lines.append(
                            "Validation Reason: Unavailable"
                        )

                else:
                    lines.append("Validation: Unavailable")

                    finding_reason = finding.get("reason")

                    if finding_reason is not None:
                        lines.append(
                            f"Finding Reason: {finding_reason}"
                        )

    # Return text without printing or writing a file.
    return "\n".join(lines).rstrip() + "\n"
