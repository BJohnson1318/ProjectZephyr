"""Project Zephyr graphical interface with threaded local scanning."""

import queue
import threading
import tkinter as tk
from tkinter import ttk

from modules.target import validate_target
from modules.ports import parse_port_spec
from modules.recon import run_recon
from modules.web_security import check_web_security
from modules.reporting import (
    build_scan_report,
    format_report_text
)


# --------------------------------------------------
# Scan execution logic
# --------------------------------------------------

def execute_scan(module, target, ports, use_https=False):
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
    validated_target = validate_target(target.strip())
    port_range = parse_port_spec(ports.strip())

    # Run the selected scanning module.
    if module == "web":
        if len(port_range) != 1:
            raise ValueError(
                "Web security checks require exactly one port"
            )

        scan_result = check_web_security(
            validated_target,
            port_range[0],
            use_https=use_https
        )

    else:
        scan_result = run_recon(
            validated_target,
            port_range
        )

    # Build a standardized report using existing functions.
    report = build_scan_report(
        module,
        scan_result
    )

    # Return readable text for the GUI.
    return format_report_text(report)


# --------------------------------------------------
# Project Zephyr GUI
# --------------------------------------------------

class ZephyrGUI:
    """Build the interface and display results from a worker thread."""

    def __init__(self, root):
        self.root = root
        self.root.title("Project Zephyr")
        self.root.geometry("720x580")
        self.root.minsize(560, 460)

        # GUI variables
        self.module_var = tk.StringVar(value="recon")
        self.target_var = tk.StringVar(value="127.0.0.1")
        self.ports_var = tk.StringVar(value="8000")
        self.https_var = tk.BooleanVar(value=False)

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
        main_frame.rowconfigure(9, weight=1)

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
        # HTTPS checkbox
        # ------------------------------------------

        self.https_checkbox = ttk.Checkbutton(
            main_frame,
            text="Use HTTPS (Web only)",
            variable=self.https_var
        )

        self.https_checkbox.grid(
            row=6,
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
            row=7,
            column=0,
            columnspan=2,
            pady=(2, 18)
        )

        # ------------------------------------------
        # Results display
        # ------------------------------------------

        ttk.Label(
            main_frame,
            text="Scan Results"
        ).grid(
            row=8,
            column=0,
            columnspan=2,
            sticky="w",
            pady=(0, 8)
        )

        results_frame = ttk.Frame(main_frame)

        results_frame.grid(
            row=9,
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
        """Update results on the tkinter main thread."""

        self.results_text.configure(
            state="normal"
        )

        self.results_text.delete(
            "1.0",
            tk.END
        )

        self.results_text.insert(
            "1.0",
            text
        )

        self.results_text.configure(
            state="disabled"
        )

    # ----------------------------------------------
    # Start a background scan
    # ----------------------------------------------

    def start_scan(self):
        """Capture user inputs and launch a worker thread."""

        # Prevent multiple scans from starting together.
        if self.scanning:
            return

        # Read tkinter variables on the GUI thread.
        module = self.module_var.get()
        target = self.target_var.get()
        ports = self.ports_var.get()

        use_https = (
            self.https_var.get()
            if module == "web"
            else False
        )

        # Update interface before starting the scan.
        self.scanning = True

        self.scan_button.configure(
            state="disabled"
        )

        self.display_result("Scanning...")

        # Network operations run on a separate thread.
        worker = threading.Thread(
            target=self.run_scan_worker,
            args=(module, target, ports, use_https),
            daemon=True
        )

        worker.start()

        # Check the queue without blocking the GUI.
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
        use_https
    ):
        """Run scanning logic without accessing tkinter widgets."""

        try:
            formatted = execute_scan(
                module,
                target,
                ports,
                use_https
            )

            # Send results to the GUI thread.
            self.result_queue.put(
                ("success", formatted)
            )

        except Exception as error:
            # Send error details to the GUI thread.
            self.result_queue.put(
                ("error", f"Scan error: {error}")
            )

    # ----------------------------------------------
    # Check for completed scan results
    # ----------------------------------------------

    def check_scan_queue(self):
        """Poll the results queue from the tkinter main thread."""

        try:
            status, message = self.result_queue.get_nowait()

        except queue.Empty:
            # The scan is still running.
            if self.scanning:
                self.root.after(
                    100,
                    self.check_scan_queue
                )

            return

        # Display results or an error.
        self.display_result(message)

        # Allow the user to start another scan.
        self.scanning = False

        self.scan_button.configure(
            state="normal"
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
