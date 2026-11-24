from copy import deepcopy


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

    # Construct the standardized report.
    report = {
        "schema_version": "1.0",
        "module": module,
        "target": target,
        "scan_status": scan_status,
        "data": deepcopy(scan_result)
    }

    return report
