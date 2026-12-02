# Project Zephyr

A Python-based, localhost-focused network reconnaissance and HTTP security-header analysis tool.

Project Zephyr is a Python cybersecurity learning and portfolio project with both a command-line interface (CLI) and a tkinter graphical user interface (GUI). It examines TCP connectivity on loopback addresses, probes reachable HTTP services, analyzes common HTTP security headers, checks findings against the collected evidence, and produces structured or human-readable reports.

Zephyr is designed for controlled local testing and defensive analysis—not for exploitation or scanning third-party systems.

## Project Overview

Zephyr brings several steps of a small security-assessment workflow into one Python application:

1. Validate an explicitly supplied target and port selection.

2. Run a reconnaissance or web-security scan.

3. Record observations and, for web scans, assess and validate header findings.

4. Optionally export a report for review or later comparison.

Both the CLI (`main.py`) and GUI (`gui.py`) are implemented. They reuse the same underlying scanning, validation, and reporting modules.

## Features

- Reconnaissance (recon): Test TCP connectivity on selected localhost ports. For open ports, attempt an HTTP HEAD request to identify basic service information such as status code and the Server header. Record connection failures and service-probing errors separately.

- Web security (web): Send an HTTP or HTTPS HEAD request and check for common security headers, including Content-Security-Policy, X-Content-Type-Options, X-Frame-Options, Referrer-Policy, and Permissions-Policy. HTTPS scans additionally check Strict-Transport-Security.

- Evidence-based validation: Compare web findings with the headers and assessments collected during the same scan. Validation results may be supported, contradicted, or inconclusive, with explanatory reasons. If validation itself reports an error, the results are not treated as trustworthy.

- Reporting: Build standardized reports containing the scan status, summary, and original observations. Export JSON or readable text from either the CLI or GUI.

- GUI: Choose a scan module, target, ports, and optional HTTPS; view color-highlighted report sections, scan status, validation decisions, and errors. Scans run in a background thread to keep the window responsive.

- GUI report export: Save the most recent completed report as JSON or text with a Save dialog. Exports reuse stored scan results instead of scanning again, and existing files are not overwritten.

- Testing: Automated unit, CLI integration, and GUI scan/export tests, including controlled localhost HTTP-server scenarios and headless GUI-logic tests.

Interpretation note: A supported validation means the reported observation is consistent with the collected evidence. It does not establish that a security vulnerability is exploitable. Missing headers and values flagged for review require context and, where appropriate, additional authorized assessment.

## Safety & Scope

Zephyr intentionally restricts its target scope:

- IPv4 loopback addresses only: 127.0.0.0/8 (for example, 127.0.0.1). External hosts, LAN addresses, and IPv6 targets are not accepted.

- Maximum of 10 ports per scan: A single port or a small inclusive range can be selected; valid port numbers are 1 through 65535.

- Observational checks only: Port connectivity and HTTP response-header inspection; no exploit execution, authentication attacks, or vulnerability exploitation.

Use Zephyr only against services you control or are explicitly authorized to test. Even on localhost, verify that the service you are probing is yours or is part of your approved test environment.

## Installation

These examples use Windows PowerShell. Install Python 3 (Python 3.10+ recommended) and Git, then clone the repository or open an existing local checkout.

```powershell
git clone https://github.com/BJohnson1318/ProjectZephyr.git
cd ProjectZephyr
```

Repository access is required if the GitHub repository is private.

Create a virtual environment and install the test dependency:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install pytest
```

Zephyr's scanner and tkinter GUI use Python's standard library; `pytest` is needed for its automated test suite. On Windows, tkinter is typically included with a standard Python installation. If PowerShell prevents activating the environment, you can run its Python interpreter directly using `.\.venv\Scripts\python.exe` instead.

## Usage

Run commands from the project root. To try a successful HTTP scan, start a controlled local service in one PowerShell window:

```powershell
py -m http.server 8000 --bind 127.0.0.1
```

Then, in a second PowerShell window, run Zephyr:

### Reconnaissance — one port

```powershell
py main.py --module recon --target 127.0.0.1 --ports 8000
```

### Reconnaissance — a port range

```powershell
py main.py --module recon --target 127.0.0.1 --ports 8000-8005
```

### Web security-header analysis

```powershell
py main.py --module web --target 127.0.0.1 --ports 8000
```

### HTTPS web analysis (requires an HTTPS-enabled local test server):

```powershell
py main.py --module web --target 127.0.0.1 --ports 8443 --https
```

The `--ports` option defaults to `8000` when omitted. The web module accepts exactly one port. `--https` selects an HTTPS connection; Python's basic `http.server` command above serves plain HTTP, not HTTPS.

## Graphical User Interface (GUI)

Zephyr also includes a desktop interface built with Python's built-in `tkinter` library. Launch it from the project root:

```powershell
py gui.py
```

The GUI opens with the **recon** module, target `127.0.0.1`, and port `8000` selected. To use it:

1. Select **recon** or **web** from the Scanning Module dropdown.
2. Enter an IPv4 loopback target and a single port or a permitted port range. **Web** scans require exactly one port; **recon** accepts up to 10 ports.
3. Optionally select **Use HTTPS** for a web scan. This checkbox is disabled for reconnaissance.
4. Click **Start Scan**. The GUI displays **Scanning...** while the background worker runs and prevents overlapping scans.
5. Review the formatted results, including port details, security-header observations, validation status, and explanatory reasons.

A scan-status label appears above the results area:

| Status | Meaning |
| --- | --- |
| `Ready` | No scan is running yet |
| `Scanning...` | The scan is running |
| `Scan finished` | Scan completed and produced a report |
| `Scan finished — request failed` | A web request failed, but a failure report was generated |
| `Scan error` | Input validation or execution raised an error |

Report headings, summaries, port states, findings, validation statuses, and errors receive different text styles to improve readability. **Supported**, **contradicted**, and **inconclusive** validation decisions remain distinct; validation errors are shown rather than presenting unreliable validations as successful. A supported observation is **not** evidence of exploitability.

### Export reports from the GUI

Once a scan has finished, choose **json** or **text** under Report Format and click **Export Report**. A Save dialog lets you select the filename and destination and suggests `.json` or `.txt` as appropriate.

- Export uses the saved standardized report; **it does not run the scanner again**.
- Export is disabled before the first completed scan and whenever a new scan is running. Starting another scan clears the previously stored report.
- Failed HTTP requests can still yield exportable failure reports.
- Existing files are **not overwritten**. Choose another name if the destination exists. Cancelling the Save dialog does nothing.

The GUI does not need any separate scanning or reporting dependency beyond Zephyr's existing modules.

## Reporting

Zephyr can save reports in two formats: JSON (`.json`) and plain text (`.txt`). In the CLI, `--format` and `--output` must be supplied together; omitting both performs a normal scan without saving a report.

### JSON — structured observations and summary

```powershell
py main.py --module web --target 127.0.0.1 --ports 8000 --format json --output reports/web_scan.json
```

### Text — human-readable results

```powershell
py main.py --module recon --target 127.0.0.1 --ports 8000-8005 --format text --output reports/recon_scan.txt
```

Reports contain the module, target, scan status, summary (when available), and relevant evidence. JSON reports preserve the original scan-result data. Failed web requests can still produce a report with `scan_status` set to `failed` and an explanation of the error.

Missing output directories are created automatically. Existing report files are not overwritten: exporting to an existing path raises an error, so choose a new filename for each run. The `reports/` directory is excluded from version control by the current `.gitignore`.

### Example output (sanitized and illustrative)

A human-readable reconnaissance report can look like this; actual states and service details depend on the local test server:

```text
========================================
        PROJECT ZEPHYR REPORT
========================================

Module: Reconnaissance
Target: 127.0.0.1
Status: Completed

SCAN SUMMARY
----------------------------------------
Total Ports: 2
Open Ports: 1
Connection Failed Ports: 1
Service Errors: 0

PORT DETAILS
----------------------------------------
Port: 8000
State: open
Service: HTTP
HTTP Status: 200

Port: 8001
State: Connection Failed
```

## Testing

Zephyr uses pytest. From the project root, run all tests:

```powershell
py -m pytest -v
```

Run a specific suite when working on one component:

```powershell
py -m pytest tests/test_reporting.py -v
py -m pytest tests/test_parser.py tests/test_cli.py -v
py -m pytest tests/test_integration.py -v
py -m pytest tests/test_gui_scan.py -v
```

The end-to-end CLI integration tests start a temporary localhost HTTP server, invoke `main.py` through a subprocess, and inspect generated reports. They do not require an unrelated service to be running on a fixed port.

The GUI scan/export tests exercise `execute_scan()`, report preservation, file saving, overwrite protection, failure reports, and queue handling without opening a tkinter window. Visual behavior should also be checked manually with `py gui.py`.

## Project Status

**Implemented:** Loopback-only reconnaissance, HTTP/HTTPS security-header analysis, evidence-based finding validation, standardized reports, CLI JSON/text export, tkinter GUI scanning, background-thread/queue updates, scan-status indicators, color-highlighted results, GUI JSON/text export, input/scope restrictions, logging, and automated tests.

**Planned:** Continued GUI usability improvements and additional test coverage as the project develops.

Project Zephyr is an educational, actively developed portfolio project. Its findings are best interpreted as local diagnostic observations, not a substitute for a comprehensive security assessment.
