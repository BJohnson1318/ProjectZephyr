"""Project Zephyr graphical interface with threaded local scanning."""
import ipaddress
import queue
import threading
import tkinter as tk
from pathlib import Path
from tkinter import ttk, filedialog, messagebox

from modules.target import validate_target
from modules.ports import parse_port_spec
from modules.recon import run_recon
from modules.web_security import check_web_security
from modules.reporting import (
    build_scan_report,
    export_report_json,
    format_report_text
)

# --------------------------------------------------
# Parse authorized lab hosts
# --------------------------------------------------

def parse_authorized_scope(raw_scope):
    """Parse comma-separated individual IPv4 lab host CIDRs.

    Return None when the field is empty, preserving
    Zephyr's default loopback-only restrictions.

    The existing target validator remains responsible
    for determining whether addresses are authorized.
    """

    if not isinstance(raw_scope, str):
        raise ValueError(
            "Authorized Lab Hosts must be text"
        )

    if not raw_scope.strip():
        return None

    entries = [
        entry.strip()
        for entry in raw_scope.split(",")
    ]

    if any(not entry for entry in entries):
        raise ValueError(
            "Authorized Lab Hosts contains an empty entry"
        )

    for entry in entries:

        # Require explicit CIDR notation.
        # ipaddress.ip_network() otherwise interprets
        # a bare IPv4 address as a /32 network.
        if "/" not in entry:
            raise ValueError(
                f"Authorized lab host must include /32: {entry}"
            )

        try:
            network = ipaddress.ip_network(
                entry,
                strict=True
            )
        except ValueError as error:
            raise ValueError(
                f"Invalid authorized lab host: {entry}"
            ) from error

        # This GUI field accepts only individual IPv4 hosts.
        if (
            not isinstance(network, ipaddress.IPv4Network)
            or network.prefixlen != 32
        ):
            raise ValueError(
                "Authorized Lab Hosts must use IPv4 /32 CIDR"
            )

        # Reuse Zephyr's existing authorization policy.
        # This also rejects public and non-RFC 1918 hosts.
        validate_target(
            str(network.network_address),
            allowed_networks=[entry]
        )

    return entries


# --------------------------------------------------
# Scan execution logic
# --------------------------------------------------

def execute_scan(
    module,
    target,
    ports,
    use_https=False,
    *,
    include_status=False,
    include_report=False,
    allowed_networks=None
):
    """Validate inputs, run a scan, and return its formatted report.

    This function is independent of tkinter widgets for easy unit testing.
    """

    if module not in ("recon", "web"):
        raise ValueError("Select a valid scanning module")

    if not isinstance(target, str):
        raise ValueError("Target IP must be a string")

    if not isinstance(ports, str):
        raise ValueError("Ports must be a string")

    # Validate user input using existing Zephyr modules.
    validated_target = validate_target(
        target.strip(),
        allowed_networks=allowed_networks
    )

    port_range = parse_port_spec(ports.strip())

    # Forward authorization only when explicitly supplied.
    # This preserves existing scanner mocks and callers.
    scope_options = (
        {"allowed_networks": allowed_networks}
        if allowed_networks is not None
        else {}
    )

    # Run the selected scanning module.
    if module == "web":
        if len(port_range) != 1:
            raise ValueError(
                "Web security checks require exactly one port"
            )

        scan_result = check_web_security(
            validated_target,
            port_range[0],
            use_https=use_https,
            **scope_options
        )

    else:
        scan_result = run_recon(
            validated_target,
            port_range,
            **scope_options
        )

    # Build a standardized report using existing functions.
    report = build_scan_report(
        module,
        scan_result
    )

    # Format the existing standardized report.
    formatted = format_report_text(report)

    # Return the complete report when the GUI needs
    # to preserve it for exporting.
    if include_report:
        return formatted, report["scan_status"], report

    # Preserve compatibility with existing tests.
    if include_status:
        return formatted, report["scan_status"]

    return formatted


# --------------------------------------------------
# Save a completed GUI report
# --------------------------------------------------

def save_gui_report(report, report_format, output_path):
    """Save an existing report without running another scan."""

    if not isinstance(report, dict):
        raise ValueError("No valid report is available")

    if report_format not in ("json", "text"):
        raise ValueError("Unsupported report format")

    if (
        not isinstance(output_path, (str, Path))
        or not str(output_path).strip()
    ):
        raise ValueError("Invalid output path")

    destination = Path(output_path)

    if not destination.name:
        raise ValueError("Output path must specify a file")

    # Reuse the existing JSON exporter.
    if report_format == "json":
        return export_report_json(
            report,
            destination
        )

    # Format text before creating the file.
    text_content = format_report_text(report)

    destination.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    # Exclusive creation prevents overwriting.
    with destination.open(
        "x",
        encoding="utf-8"
    ) as file:
        file.write(text_content)

    return destination

# --------------------------------------------------
# Report presentation helpers
# --------------------------------------------------

def report_line_tag(line):
    """Choose a display style without changing report contents."""

    value = line.strip()

    if value == "PROJECT ZEPHYR REPORT":
        return "report_title"

    if value in {
        "SCAN SUMMARY",
        "PORT DETAILS",
        "FINDING DETAILS"
    }:
        return "section_heading"

    if value == "SCAN ERROR":
        return "error"

    if value.startswith((
        "Scan error:",
        "Error:",
        "Validation Error:",
        "Service Error:",
        "Connection Error:",
        "Status: Failed"
    )):
        return "error"

    if value == "Validation: Supported":
        return "supported"

    if value == "Validation: Contradicted":
        return "contradicted"

    if value == "Validation: Inconclusive":
        return "inconclusive"

    if value == "Validation: Unavailable":
        return "unavailable"

    # TCP connection states
    if value == "State: open":
        return "supported"

    if value in {
        "State: closed",
        "State: timeout",
        "State: Connection Failed"  # Legacy reports
    }:
        return "warning"

    if value == "State: error":
        return "error"

    if value in {"Finding: Missing", "Finding: Review"}:
        return "warning"

    if value.startswith((
        "Total Ports:",
        "Open Ports:",
        "Connection Failed Ports:",
        "Service Errors:",
        "Total Findings:",
        "Missing Headers:",
        "Review Findings:",
        "Supported:",
        "Contradicted:",
        "Inconclusive:"
    )):
        return "summary"

    if value == "Summary unavailable.":
        return "unavailable"

    return None


# --------------------------------------------------
# Project Zephyr GUI
# --------------------------------------------------

class ZephyrGUI:
    """Build the interface and display results from a worker thread."""

    def __init__(self, root):
        self.root = root
        self.root.title("Project Zephyr")
        self.root.geometry("760x650")
        self.root.minsize(600, 530)

        # GUI variables
        self.module_var = tk.StringVar(value="recon")
        self.target_var = tk.StringVar(value="127.0.0.1")
        self.ports_var = tk.StringVar(value="8000")
        self.authorized_scope_var = tk.StringVar(value="")
        self.https_var = tk.BooleanVar(value=False)
        self.status_var = tk.StringVar(value="Ready")
        self.export_format_var = tk.StringVar(value="json")
        self.completed_report = None

        # Thread communication
        self.result_queue = queue.Queue()
        self.scanning = False

        # Main window layout
        self.root.columnconfigure(0, weight=1)
        self.root.rowconfigure(0, weight=1)

        main_frame = ttk.Frame(
            self.root,
            padding=20
        )

        main_frame.grid(
            row=0,
            column=0,
            sticky="nsew"
        )

        main_frame.columnconfigure(1, weight=1)
        main_frame.rowconfigure(10, weight=1)

        # ------------------------------------------
        # Application heading
        # ------------------------------------------

        ttk.Label(
            main_frame,
            text="PROJECT ZEPHYR",
            font=("Segoe UI", 20, "bold")
        ).grid(
            row=0,
            column=0,
            columnspan=2,
            sticky="w"
        )

        ttk.Label(
            main_frame,
            text="SECURITY SCANNER",
            font=("Segoe UI", 10)
        ).grid(
            row=1,
            column=0,
            columnspan=2,
            sticky="w",
            pady=(0, 14)
        )

        ttk.Separator(
            main_frame,
            orient="horizontal"
        ).grid(
            row=2,
            column=0,
            columnspan=2,
            sticky="ew",
            pady=(0, 16)
        )

        # ------------------------------------------
        # Scanning module selection
        # ------------------------------------------

        ttk.Label(
            main_frame,
            text="Scanning Module"
        ).grid(
            row=3,
            column=0,
            sticky="w",
            padx=(0, 16),
            pady=6
        )

        self.module_combo = ttk.Combobox(
            main_frame,
            textvariable=self.module_var,
            values=("recon", "web"),
            state="readonly"
        )

        self.module_combo.grid(
            row=3,
            column=1,
            sticky="ew",
            pady=6
        )

        self.module_combo.bind(
            "<<ComboboxSelected>>",
            self.update_https_state
        )

        # ------------------------------------------
        # Target IP field
        # ------------------------------------------

        ttk.Label(
            main_frame,
            text="Target IP"
        ).grid(
            row=4,
            column=0,
            sticky="w",
            padx=(0, 16),
            pady=6
        )

        self.target_entry = ttk.Entry(
            main_frame,
            textvariable=self.target_var
        )

        self.target_entry.grid(
            row=4,
            column=1,
            sticky="ew",
            pady=6
        )

        # ------------------------------------------
        # Port selection
        # ------------------------------------------

        ttk.Label(
            main_frame,
            text="Ports"
        ).grid(
            row=5,
            column=0,
            sticky="w",
            padx=(0, 16),
            pady=6
        )

        self.ports_entry = ttk.Entry(
            main_frame,
            textvariable=self.ports_var
        )

        self.ports_entry.grid(
            row=5,
            column=1,
            sticky="ew",
            pady=6
        )

        # ------------------------------------------
        # Authorized lab hosts
        # ------------------------------------------

        ttk.Label(
            main_frame,
            text="Authorized Lab Hosts"
        ).grid(
            row=6,
            column=0,
            sticky="w",
            padx=(0, 16),
            pady=6
        )

        self.authorized_scope_entry = ttk.Entry(
            main_frame,
            textvariable=self.authorized_scope_var
        )

        self.authorized_scope_entry.grid(
            row=6,
            column=1,
            sticky="ew",
            pady=6
        )

        # ------------------------------------------
        # HTTPS checkbox
        # ------------------------------------------

        self.https_checkbox = ttk.Checkbutton(
            main_frame,
            text="Use HTTPS (Web only)",
            variable=self.https_var
        )

        self.https_checkbox.grid(
            row=7,
            column=1,
            sticky="w",
            pady=(8, 12)
        )

        # ------------------------------------------
        # Start Scan button
        # ------------------------------------------

        self.scan_button = ttk.Button(
            main_frame,
            text="Start Scan",
            command=self.start_scan
        )

        self.scan_button.grid(
            row=8,
            column=0,
            columnspan=2,
            pady=(2, 18)
        )

        # ------------------------------------------
        # Results display
        # ------------------------------------------

        
        # ------------------------------------------
        # Results heading and scan-status indicator
        # ------------------------------------------

        ttk.Label(
            main_frame,
            text="Scan Results"
        ).grid(
            row=9,
            column=0,
            sticky="w",
            pady=(0, 8)
        )

        self.status_label = ttk.Label(
            main_frame,
            textvariable=self.status_var,
            font=("Segoe UI", 10, "bold")
        )

        self.status_label.grid(
            row=9,
            column=1,
            sticky="e",
            pady=(0, 8)
        )


        results_frame = ttk.Frame(main_frame)

        results_frame.grid(
            row=10,
            column=0,
            columnspan=2,
            sticky="nsew"
        )

        results_frame.columnconfigure(0, weight=1)
        results_frame.rowconfigure(0, weight=1)

        self.results_text = tk.Text(
            results_frame,
            wrap="word",
            height=10,
            padx=10,
            pady=10
        )

        self.results_text.grid(
            row=0,
            column=0,
            sticky="nsew"
        )

        scrollbar = ttk.Scrollbar(
            results_frame,
            orient="vertical",
            command=self.results_text.yview
        )

        scrollbar.grid(
            row=0,
            column=1,
            sticky="ns"
        )

        self.results_text.configure(
            yscrollcommand=scrollbar.set
        )

        # ------------------------------------------
        # Results text styles
        # ------------------------------------------

        self.results_text.tag_configure(
            "report_title",
            font=("Consolas", 12, "bold"),
            foreground="#2563EB"
        )

        self.results_text.tag_configure(
            "section_heading",
            font=("Consolas", 11, "bold"),
            foreground="#2563EB",
            spacing1=8
        )

        self.results_text.tag_configure(
            "summary",
            font=("Consolas", 10, "bold")
        )

        self.results_text.tag_configure(
            "supported",
            foreground="#15803D"
        )

        self.results_text.tag_configure(
            "contradicted",
            foreground="#B91C1C"
        )

        self.results_text.tag_configure(
            "inconclusive",
            foreground="#A16207"
        )

        self.results_text.tag_configure(
            "warning",
            foreground="#A16207"
        )

        self.results_text.tag_configure(
            "error",
            foreground="#B91C1C",
            font=("Consolas", 10, "bold")
        )

        self.results_text.tag_configure(
            "unavailable",
            foreground="#64748B"
        )

        # ------------------------------------------
        # Report export controls
        # ------------------------------------------

        export_frame = ttk.Frame(main_frame)

        export_frame.grid(
            row=11,
            column=0,
            columnspan=2,
            sticky="ew",
            pady=(12, 0)
        )

        export_frame.columnconfigure(1, weight=1)

        ttk.Label(
            export_frame,
            text="Report Format"
        ).grid(
            row=0,
            column=0,
            sticky="w",
            padx=(0, 12)
        )

        self.export_format_combo = ttk.Combobox(
            export_frame,
            textvariable=self.export_format_var,
            values=("json", "text"),
            state="readonly",
            width=12
        )

        self.export_format_combo.grid(
            row=0,
            column=1,
            sticky="w"
        )

        self.export_button = ttk.Button(
            export_frame,
            text="Export Report",
            command=self.export_report,
            state="disabled"
        )

        self.export_button.grid(
            row=0,
            column=2,
            sticky="e",
            padx=(12, 0)
        )

        # Initial results message
        self.display_result(
            "Scan results will appear here..."
        )

        self.update_https_state()

    # ----------------------------------------------
    # Enable HTTPS for web scans only
    # ----------------------------------------------

    def update_https_state(self, event=None):
        """Only web scans may use HTTPS."""

        if self.module_var.get() == "web":
            self.https_checkbox.configure(
                state="normal"
            )

        else:
            self.https_var.set(False)

            self.https_checkbox.configure(
                state="disabled"
            )

    # ----------------------------------------------
    # Update the results text area
    # ----------------------------------------------

    def display_result(self, text):
        """Show the complete report with line-based styling."""

        self.results_text.configure(state="normal")

        self.results_text.delete("1.0", tk.END)

        # Preserve all original lines and line endings.
        for line in text.splitlines(keepends=True):
            tag = report_line_tag(line)

            if tag is None:
                self.results_text.insert(tk.END, line)
            else:
                self.results_text.insert(tk.END, line, tag)

        # Show the beginning of each newly displayed report.
        self.results_text.see("1.0")

        self.results_text.configure(state="disabled")


    # ----------------------------------------------
    # Start a background scan
    # ----------------------------------------------

    def start_scan(self):
        """Read inputs on the GUI thread and start a worker."""

        # Prevent overlapping scans.
        if self.scanning:
            return

        # Read all tkinter variables on the GUI thread.
        module = self.module_var.get()
        target = self.target_var.get()
        ports = self.ports_var.get()
        raw_scope = self.authorized_scope_var.get()

        use_https = (
            self.https_var.get()
            if module == "web"
            else False
        )

        # Clear old evidence before starting another scan.
        self.completed_report = None
        self.export_button.configure(state="disabled")

        # Parse authorization before creating a worker.
        try:
            authorized_scope = parse_authorized_scope(
                raw_scope
            )

        except ValueError as error:
            self.status_var.set("Scan error")
            self.display_result(f"Scan error: {error}")
            return

        self.scanning = True
        self.status_var.set("Scanning...")

        self.scan_button.configure(state="disabled")
        self.display_result("Scanning...")

        # Keep the existing four arguments when no
        # additional authorization was supplied.
        worker_args = (
            module,
            target,
            ports,
            use_https
        )

        if authorized_scope is not None:
            worker_args += (authorized_scope,)

        worker = threading.Thread(
            target=self.run_scan_worker,
            args=worker_args,
            daemon=True
        )

        worker.start()

        # Poll for the result on the GUI thread.
        self.root.after(
            100,
            self.check_scan_queue
        )

    # ----------------------------------------------
    # Background scan worker
    # ----------------------------------------------

    def run_scan_worker(
        self,
        module,
        target,
        ports,
        use_https,
        allowed_networks=None
    ):
        """Scan in the worker thread and queue the result."""

        try:
            scan_options = {
                "include_status": True,
                "include_report": True
            }

            if allowed_networks is not None:
                scan_options["allowed_networks"] = allowed_networks

            result = execute_scan(
                module,
                target,
                ports,
                use_https,
                **scan_options
            )

            # Keep compatibility with older worker mocks
            # that return only text and status.
            if len(result) == 3:
                formatted, report_status, report = result
            else:
                formatted, report_status = result
                report = None

            if report_status == "failed":
                result_type = "request_failed"
            else:
                result_type = "success"

            # Transfer the completed report to the GUI.
            if report is not None:
                self.result_queue.put(
                    (result_type, formatted, report)
                )
            else:
                self.result_queue.put(
                    (result_type, formatted)
                )

        except Exception as error:
            self.result_queue.put(
                ("error", f"Scan error: {error}")
            )

    # ----------------------------------------------
    # Check for completed scan results
    # ----------------------------------------------

    def check_scan_queue(self):
        """Receive scan results on the main GUI thread."""

        try:
            item = self.result_queue.get_nowait()

        except queue.Empty:
            if self.scanning:
                self.root.after(
                    100,
                    self.check_scan_queue
                )
            return

        # Accept the existing two-item queue messages
        # as well as messages containing a report.
        status, message = item[:2]

        report = (
            item[2]
            if len(item) == 3
            else None
        )

        self.display_result(message)

        if status == "success":
            self.status_var.set("Scan finished")

        elif status == "request_failed":
            self.status_var.set(
                "Scan finished — request failed"
            )

        else:
            self.status_var.set("Scan error")

        # Store completed reports on the GUI thread.
        # Failed HTTP requests still have valid reports.
        if status in ("success", "request_failed"):
            self.completed_report = report
        else:
            self.completed_report = None

        self.scanning = False

        self.scan_button.configure(
            state="normal"
        )

        # The older unit tests construct the GUI without
        # its widgets, so check whether this control exists.
        if hasattr(self, "export_button"):
            export_state = (
                "normal"
                if self.completed_report is not None
                else "disabled"
            )

            self.export_button.configure(
                state=export_state
            )


    # ----------------------------------------------
    # Export the most recently completed scan
    # ----------------------------------------------

    def export_report(self):
        """Export the saved report without scanning again."""

        # Do not export when a scan is running or when
        # no completed report is available.
        if self.scanning or self.completed_report is None:
            return

        report_format = self.export_format_var.get()

        if report_format == "json":
            extension = ".json"
            file_label = "JSON Report"

        elif report_format == "text":
            extension = ".txt"
            file_label = "Text Report"

        else:
            messagebox.showerror(
                "Export Error",
                "Unsupported report format",
                parent=self.root
            )
            return

        # Ask the user where the report should be saved.
        output_path = filedialog.asksaveasfilename(
            parent=self.root,
            title="Save Project Zephyr Report",
            defaultextension=extension,
            initialfile=(
                f"zephyr_{self.completed_report['module']}"
                f"{extension}"
            ),
            filetypes=[
                (file_label, f"*{extension}"),
                ("All Files", "*.*")
            ]
        )

        # Cancelling the dialog is not an error.
        if not output_path:
            return

        try:
            saved_path = save_gui_report(
                self.completed_report,
                report_format,
                output_path
            )

        except FileExistsError:
            messagebox.showerror(
                "Report Already Exists",
                "The selected file already exists.\n"
                "Choose a different filename to protect "
                "the existing report.",
                parent=self.root
            )
            return

        except (ValueError, TypeError, OSError) as error:
            messagebox.showerror(
                "Export Failed",
                f"Unable to save report:\n{error}",
                parent=self.root
            )
            return

        messagebox.showinfo(
            "Report Saved",
            f"Report saved successfully:\n{saved_path}",
            parent=self.root
        )

# --------------------------------------------------
# Application entry point
# --------------------------------------------------

def main():
    root = tk.Tk()
    ZephyrGUI(root)
    root.mainloop()


if __name__ == "__main__":
    main()
