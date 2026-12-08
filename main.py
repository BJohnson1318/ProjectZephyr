
import argparse
import logging
import sys
from pathlib import Path

from modules.recon import run_recon
from modules.target import validate_target
from modules.ports import parse_port_spec
from modules.web_security import check_web_security
from modules.reporting import (
    build_scan_report,
    export_report_json,
    format_report_text
)


# --------------------------------------------------
# Project banner
# --------------------------------------------------

def banner():
    for _ in range(40):
        print("=", end="")
    print()

    print("            PROJECT ZEPHYR")
    print("     Penetration Testing Framework")

    for _ in range(40):
        print("=", end="")
    print()


# --------------------------------------------------
# Argument parser
# --------------------------------------------------

def setup_parser():
    parser = argparse.ArgumentParser(
        description="Project Zephyr - Penetration Testing Framework"
    )

    parser.add_argument(
        "--version",
        action="version",
        version="Project Zephyr v0.0.1"
    )

    parser.add_argument(
        "--module",
        choices=["recon", "web"]
    )

    parser.add_argument("--target")

    # Optional authorization for individual RFC 1918 lab hosts.
    # Repeating the option collects multiple CIDR entries.
    parser.add_argument(
        "--authorized-scope",
        action="append",
        default=None,
        metavar="IP/32",
        help=(
            "Explicitly authorize an individual RFC 1918 "
            "lab host using /32 CIDR notation. "
            "Repeat for additional hosts. "
            "Omitting this option permits loopback only."
        )
    )

    parser.add_argument(
        "--ports",
        default="8000"
    )

    parser.add_argument(
        "--https",
        action="store_true"
    )

    # Optional report export arguments.
    parser.add_argument(
        "--format",
        choices=["json", "text"],
        default=None,
        help="Format for an exported scan report"
    )

    parser.add_argument(
        "--output",
        default=None,
        help="Destination path for the exported report"
    )

    return parser


# --------------------------------------------------
# Validate report export arguments
# --------------------------------------------------

def validate_export_options(parser, args):
    # Both options must be supplied together.
    if (args.format is None) != (args.output is None):
        parser.error(
            "--format and --output must be specified together"
        )

    if args.format is not None:
        if not args.output.strip():
            parser.error(
                "--output must be a nonempty file path"
            )

        if args.module is None:
            parser.error(
                "--module is required when exporting a report"
            )


# --------------------------------------------------
# Logging setup
# --------------------------------------------------

def setup_logging() -> Path:
    logs_directory = (
        Path(__file__).resolve().parent / "logs"
    )

    logs_directory.mkdir(
        parents=True,
        exist_ok=True
    )

    log_file = logs_directory / "zephyr.log"

    logging.basicConfig(
        filename=log_file,
        level=logging.INFO,
        format="%(asctime)s | %(levelname)s | %(message)s",
        filemode="a",
        encoding="utf-8"
    )

    return log_file


# --------------------------------------------------
# Display finding validation results
# --------------------------------------------------

def display_validation_results(validation):
    print("=" * 40)
    print("       FINDING VALIDATION RESULTS")
    print("=" * 40)
    print()

    if "error" in validation:
        print(
            f"Validation Error : {validation['error']}\n"
        )

    elif not validation["validated_findings"]:
        print("No findings required validation.\n")

    else:
        for item in validation["validated_findings"]:
            print(f"Header : {item['header']}")
            print(
                f"Finding Status : {item['finding_status']}"
            )
            print(
                f"Validation Status : {item['validation_status']}"
            )
            print(f"Reason : {item['reason']}\n")


# --------------------------------------------------
# Save an optional scan report
# --------------------------------------------------

def save_scan_report(
    module,
    scan_result,
    report_format,
    output_path
):
    # Normal scans do not create report files.
    if report_format is None and output_path is None:
        return None

    if report_format is None or output_path is None:
        raise ValueError(
            "Report format and output path must be provided together"
        )

    if report_format not in ("json", "text"):
        raise ValueError("Unsupported report format")

    if (
        not isinstance(output_path, (str, Path))
        or not str(output_path).strip()
    ):
        raise ValueError("Invalid report output path")

    destination = Path(output_path)

    if not destination.name:
        raise ValueError(
            "Report output path must specify a file"
        )

    # Build the report from existing scan results.
    # Do not run the scanner a second time.
    report = build_scan_report(
        module,
        scan_result
    )

    # JSON export already handles safe file creation.
    if report_format == "json":
        return export_report_json(
            report,
            destination
        )

    # Generate the text before creating a file.
    text_content = format_report_text(report)

    # Create missing directories.
    destination.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    # Exclusive mode prevents overwriting existing files.
    with destination.open(
        "x",
        encoding="utf-8"
    ) as file:
        file.write(text_content)

    return destination


# --------------------------------------------------
# Main CLI execution
# --------------------------------------------------

if __name__ == "__main__":
    parser = setup_parser()
    args = parser.parse_args()

    # Reject invalid export combinations before scanning.
    validate_export_options(parser, args)

    setup_logging()

    logger = logging.getLogger(__name__)
    logger.info("Project Zephyr initialized")

    banner()

    # ----------------------------------------------
    # Reconnaissance module
    # ----------------------------------------------

    if args.module == "recon":
        try:
            # Parse and validate inputs before scanning.
            port_range = parse_port_spec(args.ports)

            validated_target = validate_target(
                args.target,
                allowed_networks=args.authorized_scope
            )

            # Forward the same explicitly supplied scope.
            # When no scope was supplied, retain the
            # existing two-argument scanner call.
            scope_options = (
                {"allowed_networks": args.authorized_scope}
                if args.authorized_scope is not None
                else {}
            )

            recon_results = run_recon(
                validated_target,
                port_range,
                **scope_options
            )

            # Export only when requested.
            saved_path = save_scan_report(
                "recon",
                recon_results,
                args.format,
                args.output
            )

            if saved_path is not None:
                print(f"Report saved to: {saved_path}")

        except (ValueError, OSError, TypeError) as error:
            print(f"Error: {error}")
            sys.exit(1)

        except Exception:
            logger.exception(
                "An unexpected error occurred while running "
                "the reconnaissance module"
            )
            print(
                "An error occurred. Check logs/zephyr.log"
            )
            sys.exit(1)

    # ----------------------------------------------
    # Web security module
    # ----------------------------------------------

    elif args.module == "web":
        try:
            port_range = parse_port_spec(args.ports)

            validated_target = validate_target(
                args.target,
                allowed_networks=args.authorized_scope
            )

            scope_options = (
                {"allowed_networks": args.authorized_scope}
                if args.authorized_scope is not None
                else {}
            )

            if len(port_range) != 1:
                raise ValueError(
                    "Web security checks require exactly one port"
                )

            selected_port = port_range[0]

            web_check = check_web_security(
                validated_target,
                selected_port,
                use_https=args.https,
                **scope_options
            )

            # Preserve existing terminal output.
            if "error" in web_check:
                print(
                    f"Error occurred : {web_check['error']}"
                )

            else:
                print(f"Target : {validated_target}")
                print(f"Port : {selected_port}")
                print(
                    f"Protocol : {web_check['protocol']}"
                )
                print(
                    f"HTTP Status : {web_check['status']}\n"
                )

                for header, value in web_check[
                    "security_headers"
                ]["present"].items():
                    print(f"{header} : {value}")

                for header, assessment in web_check[
                    "assessments"
                ].items():
                    print(
                        f"{header} : {assessment['status']}"
                    )
                    print(
                        f"Reason : {assessment['reason']}\n"
                    )

                for header in web_check[
                    "security_headers"
                ]["missing"]:
                    print(f"{header} : MISSING\n")

                # Display validation information.
                validation = web_check["validation"]
                display_validation_results(validation)

            # IMPORTANT:
            # This block is outside the successful-scan
            # else branch. Failed HTTP scans can be exported.
            saved_path = save_scan_report(
                "web",
                web_check,
                args.format,
                args.output
            )

            if saved_path is not None:
                print(f"Report saved to: {saved_path}")

        except (ValueError, OSError, TypeError) as error:
            print(f"Error: {error}")
            sys.exit(1)

        except Exception:
            logger.exception(
                "An unexpected error occurred while running "
                "the web security module"
            )
            print(
                "An error occurred. Check logs/zephyr.log"
            )
            sys.exit(1)
