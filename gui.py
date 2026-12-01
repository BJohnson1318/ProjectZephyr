"""Project Zephyr GUI foundation.

This interface does not run scans yet. Scanner integration will be added
in a later development task.
"""

import tkinter as tk
from tkinter import ttk


class ZephyrGUI:
    """Build and manage the initial Project Zephyr interface."""

    def __init__(self, root):
        self.root = root
        self.root.title("Project Zephyr")
        self.root.geometry("720x580")
        self.root.minsize(560, 460)

        # Variables will be read by the scanner in a later task.
        self.module_var = tk.StringVar(value="recon")
        self.target_var = tk.StringVar(value="127.0.0.1")
        self.ports_var = tk.StringVar(value="8000")
        self.https_var = tk.BooleanVar(value=False)

        self.root.columnconfigure(0, weight=1)
        self.root.rowconfigure(0, weight=1)

        main_frame = ttk.Frame(self.root, padding=20)
        main_frame.grid(row=0, column=0, sticky="nsew")
        main_frame.columnconfigure(1, weight=1)
        main_frame.rowconfigure(9, weight=1)

        # Heading
        ttk.Label(
            main_frame,
            text="PROJECT ZEPHYR",
            font=("Segoe UI", 20, "bold"),
        ).grid(row=0, column=0, columnspan=2, sticky="w")

        ttk.Label(
            main_frame,
            text="SECURITY SCANNER",
            font=("Segoe UI", 10),
        ).grid(row=1, column=0, columnspan=2, sticky="w", pady=(0, 14))

        ttk.Separator(main_frame, orient="horizontal").grid(
            row=2, column=0, columnspan=2, sticky="ew", pady=(0, 16)
        )

        # Module selection
        ttk.Label(main_frame, text="Scanning Module").grid(
            row=3, column=0, sticky="w", padx=(0, 16), pady=6
        )

        self.module_combo = ttk.Combobox(
            main_frame,
            textvariable=self.module_var,
            values=("recon", "web"),
            state="readonly",
        )

        self.module_combo.grid(row=3, column=1, sticky="ew", pady=6)
        self.module_combo.bind(
            "<<ComboboxSelected>>",
            self.update_https_state
        )

        # Target IP
        ttk.Label(main_frame, text="Target IP").grid(
            row=4, column=0, sticky="w", padx=(0, 16), pady=6
        )

        self.target_entry = ttk.Entry(
            main_frame,
            textvariable=self.target_var
        )
        self.target_entry.grid(row=4, column=1, sticky="ew", pady=6)

        # Port specification
        ttk.Label(main_frame, text="Ports").grid(
            row=5, column=0, sticky="w", padx=(0, 16), pady=6
        )

        self.ports_entry = ttk.Entry(
            main_frame,
            textvariable=self.ports_var
        )
        self.ports_entry.grid(row=5, column=1, sticky="ew", pady=6)

        # HTTPS applies only to the web module.
        self.https_checkbox = ttk.Checkbutton(
            main_frame,
            text="Use HTTPS (Web only)",
            variable=self.https_var,
        )
        self.https_checkbox.grid(
            row=6,
            column=1,
            sticky="w",
            pady=(8, 12)
        )

        # Scan button is a placeholder for now.
        self.scan_button = ttk.Button(
            main_frame,
            text="Start Scan",
            command=self.show_placeholder,
        )
        self.scan_button.grid(
            row=7,
            column=0,
            columnspan=2,
            pady=(2, 18)
        )

        ttk.Label(main_frame, text="Scan Results").grid(
            row=8,
            column=0,
            columnspan=2,
            sticky="w",
            pady=(0, 8)
        )

        # Resizable text display with a vertical scrollbar.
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
            pady=10,
        )
        self.results_text.grid(
            row=0,
            column=0,
            sticky="nsew"
        )

        scrollbar = ttk.Scrollbar(
            results_frame,
            orient="vertical",
            command=self.results_text.yview,
        )
        scrollbar.grid(
            row=0,
            column=1,
            sticky="ns"
        )

        self.results_text.configure(
            yscrollcommand=scrollbar.set
        )

        self.results_text.insert(
            "1.0",
            "Scan results will appear here..."
        )

        self.results_text.configure(state="disabled")

        # Set the correct initial checkbox state.
        self.update_https_state()

    def update_https_state(self, event=None):
        """Enable HTTPS for web scans only."""

        if self.module_var.get() == "web":
            self.https_checkbox.configure(state="normal")

        else:
            self.https_var.set(False)
            self.https_checkbox.configure(state="disabled")

    def show_placeholder(self):
        """Display a message instead of running a real scan."""

        self.results_text.configure(state="normal")

        self.results_text.delete("1.0", tk.END)

        self.results_text.insert(
            "1.0",
            "Scan execution not connected yet."
        )

        self.results_text.configure(state="disabled")


def main():
    root = tk.Tk()
    ZephyrGUI(root)
    root.mainloop()


if __name__ == "__main__":
    main()
