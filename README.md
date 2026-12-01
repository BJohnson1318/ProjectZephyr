# Project Zephyr

A Python-based, localhost-focused network reconnaissance and HTTP security-header analysis tool.

Project Zephyr is a command-line cybersecurity learning and portfolio project. It examines TCP port connectivity on loopback addresses, probes reachable HTTP services, evaluates common HTTP security headers, validates findings against the response evidence, and exports structured or human-readable reports.

Zephyr is designed for controlled local testing and defensive analysis—not for exploitation or scanning third-party systems.

## Project Overview

Zephyr brings several steps of a small security-assessment workflow into one Python application:

1. Validate an explicitly supplied target and port selection.

2. Run a reconnaissance or web-security scan.

3. Record observations and, for web scans, assess and validate header findings.

4. Optionally export a report for review or later comparison.

The CLI is implemented today. A graphical user interface (GUI) is a future project milestone.

## Features

- Reconnaissance (recon): Test TCP connectivity on selected localhost ports. For open ports, attempt an HTTP HEAD request to identify basic service information such as status code and the Server header. Record connection failures and service-probing errors separately.

- Web security (web): Send an HTTP or HTTPS HEAD request and check for common security headers, including Content-Security-Policy, X-Content-Type-Options, X-Frame-Options, Referrer-Policy, and Permissions-Policy. HTTPS scans additionally check Strict-Transport-Security.

- Evidence-based validation: Compare web findings with the headers and assessments collected during the same scan. Validation results may be supported, contradicted, or inconclusive, with explanatory reasons. If validation itself reports an error, the results are not treated as trustworthy.

- Reporting: Build a standardized report with a scan status, summary, and original observations. Export formatted JSON or readable text reports.

- Testing: Automated unit and CLI integration tests, including controlled localhost HTTP-server scenarios.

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

Zephyr's current CLI uses Python's standard library; pytest is needed for its automated test suite. If PowerShell prevents activating the environment, you can run its Python interpreter directly using .\.venv\Scripts\python.exe instead.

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

The --ports option defaults to 8000 when omitted. The web module accepts exactly one port. --https selects an HTTPS connection; Python's basic http.server command above serves plain HTTP, not HTTPS.

## Reporting

Zephyr can save reports in two formats. Both --format and --output must be supplied together; omitting both performs a normal scan without saving a report.

### JSON — structured observations and summary

```powershell
py main.py --module web --target 127.0.0.1 --ports 8000 --format json --output reports/web_scan.json
```

### Text — human-readable results

```powershell
py main.py --module recon --target 127.0.0.1 --ports 8000-8005 --format text --output reports/recon_scan.txt
```

Reports contain the module, target, scan status, summary (when available), and relevant evidence. JSON reports preserve the original scan-result data. Failed web requests can still produce a report with scan_status set to failed and an explanation of the error.

Missing output directories are created automatically. Existing report files are never overwritten: exporting to an existing path raises an error, so choose a new filename for each run. The reports/ directory is excluded from version control by the current .gitignore.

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
```

The end-to-end integration tests start a temporary localhost HTTP server, invoke main.py through a subprocess, and inspect generated reports. They do not require an unrelated service to be running on a fixed port.

## Project Status

Implemented: CLI reconnaissance, HTTP/HTTPS header analysis, finding validation, standardized scan reports, JSON and text export, input/scope restrictions, logging, and automated tests.

Planned: A graphical user interface (GUI) to make scan configuration, results, and report review more accessible. The GUI is not yet available.

Project Zephyr is an educational, actively developed portfolio project. Its findings are best interpreted as local diagnostic observations, not a substitute for a comprehensive security assessment.
