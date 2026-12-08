# Project Zephyr

A Python-based network reconnaissance and HTTP security-header analysis tool for loopback and explicitly authorized private lab hosts.

Project Zephyr is an educational cybersecurity and portfolio project with both a command-line interface (CLI) and a tkinter graphical user interface (GUI).

By default, Zephyr accepts only IPv4 loopback targets. Individual RFC 1918 private lab machines can be added through an explicit authorization scope.

Zephyr provides TCP connectivity checks, HTTP service probing, security-header analysis, evidence-based finding validation, and JSON or human-readable text reporting.

**Project Zephyr is designed for controlled, authorized defensive testing—not exploitation or unrestricted network scanning.**

## Project Overview

Zephyr combines several steps of a small security-assessment workflow into one Python application:

1. Validate an explicitly supplied target, authorized scope, and port selection.
2. Run reconnaissance or HTTP security-header analysis.
3. Record network connection results and service observations.
4. Evaluate HTTP security-header findings.
5. Validate findings against the collected evidence.
6. Display results through the CLI or GUI.
7. Optionally export structured JSON or readable text reports.

Both interfaces reuse the same underlying scanning, validation, and reporting modules.

## Features

### Network Reconnaissance

- Check TCP connectivity on selected authorized ports.
- Distinguish open, closed, timed-out, and other connection-error states.
- Attempt HTTP HEAD requests on open TCP ports.
- Identify basic HTTP service information, including status code and the Server header.
- Preserve TCP connection errors separately from HTTP service-probing errors.
- Process up to 10 ports sequentially.
- Enforce authorization before establishing network connections.

### HTTP Security Analysis

Inspect common HTTP security headers, including:

- Content-Security-Policy
- X-Content-Type-Options
- X-Frame-Options
- Referrer-Policy
- Permissions-Policy
- Strict-Transport-Security (HTTPS only)

Zephyr identifies missing headers and evaluates selected header values that may require further review.

### Evidence-Based Validation

Compare reported findings with the observations collected during the same scan.

Validation results may be:

- **Supported:** The finding agrees with the collected evidence.
- **Contradicted:** The finding conflicts with the collected evidence.
- **Inconclusive:** Available evidence is insufficient for a reliable determination.

If validation itself fails, Zephyr reports the error rather than treating the findings as successfully validated.

A supported observation does not establish that a vulnerability is exploitable.

### Authorized Target Validation

- Localhost-only operation by default.
- Optional authorization of individual RFC 1918 private IPv4 hosts.
- Exact-host `/32` scope restrictions.
- Rejection of unauthorized neighboring hosts.
- Rejection of public IP addresses, IPv6 targets, and broad private networks.
- Independent validation in underlying network connection functions.
- CLI and GUI support for supplying authorized lab hosts.

### Reporting

- Standardized scan reports.
- Scan status and summary information.
- Detailed TCP connection results.
- HTTP service observations and errors.
- Security-header findings and validation results.
- JSON export for structured evidence.
- Plain-text export for human-readable results.
- Protection against overwriting existing report files.

### Graphical User Interface

The tkinter GUI provides:

- Reconnaissance and web-security module selection.
- Target IP and port selection.
- Authorized Lab Hosts input.
- Optional HTTPS selection for web scans.
- Background scanning to keep the interface responsive.
- Scan-status indicators.
- Color-highlighted reports and error messages.
- JSON and text report exporting.
- Prevention of overlapping scans.

### Automated Testing

Zephyr includes automated tests for:

- Target validation and authorization boundaries.
- Port parsing and scan limits.
- TCP connection states.
- HTTP service-probing errors.
- Reconnaissance results and scope propagation.
- Security-header analysis and finding validation.
- CLI argument parsing and scope integration.
- GUI scanning, threading, and scope integration.
- JSON and text report formatting and export.
- Controlled localhost HTTP-server integration scenarios.

---

## Safety & Scope

Project Zephyr is **loopback-only by default**. Additional private lab hosts must be explicitly authorized by the operator.

### Allowed Targets

**Default scope**

IPv4 loopback network:

```text
127.0.0.0/8
```

Examples include `127.0.0.1` and other addresses within the IPv4 loopback range.

**Explicitly authorized private hosts**

Individual IPv4 addresses within the RFC 1918 ranges:

| Private range | Description |
| --- | --- |
| `10.0.0.0/8` | Private IPv4 |
| `172.16.0.0/12` | Private IPv4 |
| `192.168.0.0/16` | Private IPv4 |

Additional private hosts must be supplied individually using `/32` CIDR notation.

For example:

```text
192.168.56.10/32
```

A `/32` authorizes one IPv4 address, not the entire subnet.

### Prohibited Targets and Scope Definitions

Zephyr rejects:

- Private addresses without matching authorization.
- Public IPv4 addresses, even when explicitly supplied.
- IPv6 addresses and IPv6 networks.
- Broad private network authorization such as `192.168.56.0/24`.
- Invalid or malformed scope entries.
- Unauthorized neighboring machines.
- Non-RFC 1918 external addresses.

### Port Restrictions

- Valid TCP ports are 1 through 65535.
- Reconnaissance scans may contain no more than 10 ports.
- Port ranges are inclusive.
- Reconnaissance scans are sequential.
- Web-security scans require exactly one port.

### Authorization Requirements

**Only scan machines you own or are explicitly authorized to assess.**

Supplying an address through `--authorized-scope` or the GUI Authorized Lab Hosts field represents the operator's authorization claim. Zephyr cannot independently verify ownership or legal permission.

Before performing a private-network scan:

1. Confirm the target belongs to your approved lab environment.
2. Verify its current IPv4 address.
3. Confirm the ports you are permitted to assess.
4. Verify that the service and testing conditions are approved.
5. Keep the scan limited to the approved hosts and ports.

The CLI and GUI use the shared `validate_target()` function. TCP and HTTP/HTTPS connection functions independently validate the target again before connecting.

Zephyr performs observational network checks and HTTP-header inspection. It does not perform exploit execution, authentication attacks, or vulnerability exploitation.

---

## Installation

These examples use Windows PowerShell.

### Requirements

- Python 3 (Python 3.10+ recommended)
- Git
- pytest for automated testing
- tkinter for the GUI (normally included with standard Windows Python installations)

### Clone the Repository

```powershell
git clone https://github.com/BJohnson1318/ProjectZephyr.git
cd ProjectZephyr
```

Repository access is required if the GitHub repository is private.

### Create a Virtual Environment

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
```

### Install Test Dependencies

```powershell
python -m pip install --upgrade pip
python -m pip install pytest
```

Zephyr's scanning and GUI components use Python's standard library.

If PowerShell prevents virtual-environment activation, you can run the environment's Python interpreter directly:

```powershell
.\.venv\Scripts\python.exe
```

---

## Command-Line Usage

Run all commands from the project root.

### Start a Controlled Local HTTP Server

For initial localhost testing, open a PowerShell window and run:

```powershell
py -m http.server 8000 --bind 127.0.0.1
```

Leave that server running while testing.

Open another PowerShell window for Zephyr.

### Reconnaissance — Single Port

```powershell
py main.py --module recon --target 127.0.0.1 --ports 8000
```

### Reconnaissance — Port Range

```powershell
py main.py --module recon --target 127.0.0.1 --ports 8000-8005
```

### HTTP Security-Header Analysis

```powershell
py main.py --module web --target 127.0.0.1 --ports 8000
```

### HTTPS Security-Header Analysis

```powershell
py main.py --module web --target 127.0.0.1 --ports 8443 --https
```

The HTTPS example requires an HTTPS-enabled test server.

Python's basic `http.server` command serves plain HTTP, not HTTPS.

### CLI Options

| Argument | Description |
| --- | --- |
| `--module` | Select `recon` or `web`. |
| `--target` | IPv4 address to scan. |
| `--ports` | Single port or inclusive range; defaults to `8000`. |
| `--https` | Use HTTPS for web-security analysis. |
| `--authorized-scope` | Authorize an individual RFC 1918 private lab host. |
| `--format` | Select `json` or `text` for report export. |
| `--output` | Output filename for an exported report. |
| `--version` | Display the application version. |

Use the following command to display the current CLI options:

```powershell
py main.py --help
```

### Authorized Private Lab Scanning

The optional `--authorized-scope` argument permits an explicitly authorized private lab host using `/32` CIDR notation.

For example, if `192.168.56.10` belongs to your approved laboratory environment:

```powershell
py main.py --module recon --target 192.168.56.10 --ports 8000 --authorized-scope 192.168.56.10/32
```

The option supports repeated arguments to authorize multiple individual hosts:

```powershell
py main.py --module recon --target 192.168.56.10 --ports 8000 --authorized-scope 192.168.56.10/32 --authorized-scope 192.168.56.11/32
```

**Each scan still targets only the address supplied using `--target`.** Providing multiple authorized addresses does not initiate a scan of all those hosts.

If `--authorized-scope` is omitted, only IPv4 loopback targets are permitted.

A private target without a matching authorized scope is rejected before scanning begins.

The following scope definitions are not permitted:

```text
192.168.56.0/24
8.8.8.8/32
::1/128
```

The CLI does not bypass the shared target validator. The scanning functions receive the same scope and independently enforce authorization before establishing connections.

---

## Graphical User Interface (GUI)

Zephyr includes a desktop interface built with Python's tkinter library.

Launch it from the project root:

```powershell
py gui.py
```

### GUI Configuration

The application starts with:

- Scanning Module: `recon`
- Target IP: `127.0.0.1`
- Ports: `8000`
- Authorized Lab Hosts: empty
- HTTPS: disabled
- Scan Status: `Ready`

To perform a scan:

1. Select `recon` or `web` from the Scanning Module dropdown.
2. Enter an IPv4 loopback address or an explicitly authorized private lab target.
3. Select a permitted port or port range.
4. If required, enter the authorized private host CIDR addresses.
5. Enable HTTPS when using the web-security module against an HTTPS service.
6. Click **Start Scan**.
7. Review the formatted findings and connection results.

The HTTPS checkbox is disabled for reconnaissance scans.

### Authorized Lab Hosts Field

The GUI provides an **Authorized Lab Hosts** field between the Ports field and the HTTPS checkbox.

This field is empty by default, preserving localhost-only behavior.

Enter one or more explicitly authorized `/32` private IPv4 CIDRs, separated by commas:

```text
192.168.56.10/32, 192.168.56.11/32
```

For an individual lab machine, enter:

```text
192.168.56.10/32
```

The **Target IP** field identifies the single machine being scanned.

The **Authorized Lab Hosts** field identifies the additional private machines the operator claims are within the approved scope.

The GUI rejects:

- Missing or malformed CIDR entries.
- Broad networks such as `/24`.
- Public IPv4 addresses.
- IPv6 addresses.
- Empty comma-separated entries.
- Addresses not permitted by the shared validator.

The GUI reads and parses the scope field on the main tkinter thread before creating a scan worker.

The resulting scope is passed through `execute_scan()` to the selected scanning function.

Underlying TCP and HTTP/HTTPS connection functions independently validate the same scope.

### Background Scanning

Network scans execute in a background worker thread so the application remains responsive.

The GUI uses a queue to transfer completed scan results back to the main tkinter thread.

Starting a scan:

- Clears the previous completed report.
- Disables report exporting.
- Updates the status to `Scanning...`.
- Disables the Start Scan button.
- Prevents overlapping scan requests.

After completion, the GUI displays the formatted results and re-enables the appropriate controls.

### Scan Status Indicators

| Status | Meaning |
| --- | --- |
| `Ready` | No scan is currently running. |
| `Scanning...` | A scan is in progress. |
| `Scan finished` | The scan completed. |
| `Scan finished — request failed` | A web request failed, but a failure report was generated. |
| `Scan error` | Input validation or scan execution raised an error. |

### Result Styling

The GUI highlights report headings, summaries, connection states, service errors, and validation decisions.

TCP states are styled according to the observed result:

| State | Styling |
| --- | --- |
| `open` | Green |
| `closed` | Amber |
| `timeout` | Amber |
| `error` | Red |
| `Connection Error:` | Red |

HTTP service errors and validation errors are also highlighted.

Validation decisions remain visually distinct:

- Supported
- Contradicted
- Inconclusive
- Unavailable

Styling does not modify the underlying report text or exported evidence.

### Export Reports from the GUI

After a scan has finished:

1. Select `json` or `text` under Report Format.
2. Click **Export Report**.
3. Choose a destination and filename.
4. Save the report.

The GUI preserves the most recently completed standardized report, so exporting does not initiate another scan.

Additional behaviors:

- Export is disabled until a completed report is available.
- Starting a new scan clears the previous report.
- Failed web requests may still produce exportable failure reports.
- Existing files are not overwritten.
- Cancelling the Save dialog does not create a report.

---

## TCP Connection Results

Zephyr reports TCP connectivity using structured results rather than a simple boolean.

### Connection States

| State | Meaning |
| --- | --- |
| `open` | A TCP connection was successfully established. |
| `closed` | The connection was explicitly refused. |
| `timeout` | A connection was not established before the timeout. |
| `error` | Another network or operating-system error occurred. |

### Important Interpretation Notes

**An open port means a TCP connection succeeded.**

It does not necessarily mean the service is HTTP or that an HTTP request will succeed.

**A closed port means the connection was explicitly refused.**

This indicates the connection attempt received a refusal, not necessarily that the entire machine is unavailable.

**A timeout does not prove a firewall filtered the connection.**

Possible causes include routing behavior, filtering, host unavailability, packet loss, or other network conditions.

**A connection error indicates another operating-system or network failure.**

The reported error message provides additional diagnostic context.

### Connection Errors vs. Service Errors

Zephyr preserves two distinct failure categories.

**TCP connection error**

A failure encountered while attempting to establish the initial TCP connection.

Example:

```text
Port: 8001
State: closed
Connection Error: TCP connection refused
```

**HTTP service error**

A problem encountered while probing an already-open TCP port for HTTP service information.

Example:

```text
Port: 8002
State: open
Service Error: HTTP error: Malformed response
```

A TCP connection can succeed even when the service does not understand or respond to an HTTP HEAD request.

### HTTP Probe Reliability

The HTTP service probe handles and reports:

- Timeouts.
- Connection refusals.
- Connection resets.
- Early server disconnections.
- Malformed HTTP responses.
- General network errors.

The scanner does not automatically reclassify an established TCP connection as closed because HTTP service identification failed.

### Sequential Scanning

Reconnaissance processes ports in the order they were supplied.

It does not launch parallel port scans.

The maximum remains 10 ports per reconnaissance scan.

---

## Reporting

Zephyr supports standardized JSON and human-readable text reports.

Both the CLI and GUI reuse the existing reporting functions.

### JSON Report Export

Example:

```powershell
py main.py --module recon --target 127.0.0.1 --ports 8000 --format json --output reports/recon_scan.json
```

JSON reports preserve structured scan data, including:

- Schema version.
- Scanning module.
- Target.
- Scan status.
- Scan summary.
- Detailed port observations.
- Connection and service errors.
- Security-header findings and validation information, when applicable.

### Text Report Export

Example:

```powershell
py main.py --module recon --target 127.0.0.1 --ports 8000 --format text --output reports/recon_scan.txt
```

Text reports provide a readable summary of the same observations.

The CLI requires `--format` and `--output` together.

Omitting both performs a normal scan without saving a report.

### Report Behavior

Reports include the module, target, scan status, summary when available, and relevant observations.

Failed web requests can still produce reports with `scan_status` set to `failed`.

Reconnaissance reports may complete successfully even when individual ports are closed, time out, or encounter connection errors.

The reconnaissance summary reports:

- Total Ports
- Open Ports
- Connection Failed Ports
- Service Errors

Connection Failed Ports includes unsuccessful TCP outcomes such as `closed`, `timeout`, and `error`.

The detailed report retains the individual state and error information.

Missing report directories are created automatically.

Existing report files are not overwritten. If the destination already exists, use another filename.

The `reports/` directory is excluded from version control by `.gitignore`.

### Example Reconnaissance Report

The following example is illustrative and does not represent a verified live scan:

```text
========================================
        PROJECT ZEPHYR REPORT
========================================

Module: Reconnaissance
Target: 127.0.0.1
Status: Completed

SCAN SUMMARY
----------------------------------------
Total Ports: 3
Open Ports: 1
Connection Failed Ports: 2
Service Errors: 0

PORT DETAILS
----------------------------------------
Port: 8000
State: open
Service: HTTP
HTTP Status: 200
Server: TestServer

Port: 8001
State: closed
Connection Error: TCP connection refused

Port: 8002
State: timeout
Connection Error: TCP connection timed out
```

Actual results depend on the target service, operating system, network conditions, and approved test environment.

---

## Testing

Project Zephyr uses pytest for automated testing.

Run all tests from the project root:

```powershell
py -m pytest -v
```

### Target Validation Tests

```powershell
py -m pytest tests/test_target.py -v
```

### TCP and Reconnaissance Tests

```powershell
py -m pytest tests/test_tcp.py tests/test_recon.py tests/test_results.py -v
```

### HTTP Service Tests

```powershell
py -m pytest tests/test_services.py -v
```

### CLI Tests

```powershell
py -m pytest tests/test_parser.py tests/test_cli.py -v
```

### GUI Tests

```powershell
py -m pytest tests/test_gui_scan.py -v
```

### Reporting Tests

```powershell
py -m pytest tests/test_reporting.py -v
```

### Integration Tests

```powershell
py -m pytest tests/test_integration.py -v
```

The CLI integration tests start a temporary localhost HTTP server, execute `main.py` through a subprocess, and inspect the results and exported reports.

They do not require a private-network machine.

The GUI unit tests exercise scanning, scope propagation, queue handling, results formatting, and export behavior without opening a desktop window.

GUI layout and styling should additionally be checked manually.

### Reliability Testing

Automated tests simulate:

- Successful TCP connections.
- Explicit connection refusals.
- TCP timeouts.
- Other network failures.
- Successful HTTP responses.
- HTTP response timeouts.
- Connection resets.
- Early HTTP disconnections.
- Malformed HTTP responses.
- Authorized and unauthorized target handling.
- Maximum-port restrictions.
- Sequential scanning.
- JSON and text report preservation.

Mocked connections allow these behaviors to be tested without scanning private networks.

---

## Controlled Private-Network Testing

Private-network testing must be limited to machines and ports that are explicitly authorized.

For example, suppose `192.168.56.10` is an approved laboratory machine.

### Prepare a Listening Service

On the lab machine, start a controlled HTTP service:

```powershell
py -m http.server 8000 --bind 192.168.56.10
```

Confirm the address belongs to that machine and the service is actually listening.

Also confirm that a second approved test port, such as `8001`, has no listening service.

### Scan the Approved Ports

From the Zephyr machine:

```powershell
py main.py --module recon --target 192.168.56.10 --ports 8000-8001 --authorized-scope 192.168.56.10/32
```

This targets one explicitly authorized host and two ports.

### Interpret the Observations

| Scenario | Possible result |
| --- | --- |
| Listening HTTP service | `open`, potentially with HTTP information |
| Non-listening port | `closed` if explicitly refused |
| Unresponsive connection | `timeout` |
| Network or operating-system failure | `error` |

Do not assume that a non-listening service must always produce `closed`. Firewall and network behavior may affect the outcome.

### Record the Test Evidence

For portfolio verification, record:

- Test date.
- Approved target IPv4 address.
- Authorized CIDR scope.
- Ports tested.
- Listening-service configuration.
- Actual results for each port.
- Any TCP or HTTP error details.
- JSON or text report filenames.

A successful mocked test does not replace real-network verification.

Do not describe a private-network test as completed until it has actually been performed and the observed results recorded.

---

## Project Status

### Implemented

- Loopback-only scanning by default.
- Explicit RFC 1918 private-host authorization.
- Individual `/32` scope restrictions.
- CLI `--authorized-scope` support.
- GUI Authorized Lab Hosts integration.
- Scope validation at network connection boundaries.
- Sequential TCP reconnaissance.
- Maximum 10-port reconnaissance restriction.
- Structured TCP states: `open`, `closed`, `timeout`, and `error`.
- Detailed TCP and HTTP service error reporting.
- HTTP and HTTPS security-header analysis.
- Evidence-based finding validation.
- Standardized scan reporting.
- JSON and plain-text export.
- Tkinter GUI scanning and results presentation.
- Background scan workers and queue-based results.
- GUI report exporting without rescanning.
- Automated unit and integration tests.

### Final Verification

Before declaring Phase 7 fully verified, complete and record:

1. The full automated regression-test suite.
2. JSON and text report-export checks.
3. Manual GUI presentation verification.
4. A limited scan of an explicitly authorized private lab machine.
5. Observed results from one listening and one non-listening port.

Project Zephyr is an educational, actively developed cybersecurity portfolio project.

Its findings should be interpreted as controlled network diagnostic observations, not as proof of exploitability or a substitute for a comprehensive security assessment.
