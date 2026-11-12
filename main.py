import argparse
import logging
import sys
from pathlib import Path
from modules.recon import run_recon
from modules.target import validate_target
from modules.ports import parse_port_spec
from modules.web_security import check_web_security

# This creates the head banner of the project
def banner():
    for _ in range(40):
        print("=", end="")
    print()
    print("            PROJECT ZEPHYR")
    print("     Penetration Testing Framework")
    for _ in range(40):
        print("=", end="")
    print()

# sets up and defines the parser used in the powershell
def setup_parser():
    parser = argparse.ArgumentParser(description="Project Zephyr - Penetration Testing Framework")
    parser.add_argument("--version", action="version", version="Project Zephyr v0.0.1")
    parser.add_argument("--module", choices=["recon","web"])
    parser.add_argument("--target")
    parser.add_argument("--ports", default="8000")
    parser.add_argument("--https", action="store_true")
    return parser

# creates and stores all of the log information when running the program
def setup_logging() -> Path:
    logs_directory = Path(__file__).resolve().parent / "logs"
    logs_directory.mkdir(parents=True, exist_ok=True)
    log_file = logs_directory / "zephyr.log"
    logging.basicConfig(
        filename=log_file,
        level=logging.INFO,
        format="%(asctime)s | %(levelname)s | %(message)s",
        filemode="a",
        encoding="utf-8",
    )
    return log_file

if __name__ == "__main__":
    parser = setup_parser()
    args = parser.parse_args()
    setup_logging()
    logger = logging.getLogger(__name__)
    logger.info("Project Zephyr initialized")
    banner()

    if args.module == "recon":
        try:
            port_range = parse_port_spec(args.ports)
            validated_target = validate_target(args.target)

            run_recon(validated_target, port_range)

        except ValueError as error:
            print(error)
            sys.exit(1)
        except Exception:
            logger.exception("An unexpected Error occurred while running the reconnaissance module")
            print("An Error occurred. Check logs/zephyr.log")
            sys.exit(1)
    elif args.module == "web":
        try:
            port_range = parse_port_spec(args.ports)
            validated_target = validate_target(args.target)

            if len(port_range) != 1:
                raise ValueError(
                    "Web security checks require exactly one port"
                )
            else:
                selected_port = port_range[0]

            web_check = check_web_security(validated_target, selected_port,use_https=args.https)

            if "error" in web_check:
                print(f"Error occurred : {web_check['error']}")
            else:
                print(f"Target : {validated_target}")
                print(f"Port : {selected_port}")
                print(f"Protocol : {web_check['protocol']}")
                print(f"HTTP Status : {web_check['status']}\n")

                for header, value in web_check["security_headers"]["present"].items():
                    print(f"{header} : {value}")                
                
                for header, assessment in web_check["assessments"].items():
                    print(f"{header} : {assessment['status']}")
                    print(f"Reason : {assessment['reason']}\n")
                
                for header in web_check["security_headers"]["missing"]:
                    print(f"{header} : MISSING\n")

                print("=" * 40)
                print("       FINDING VALIDATION RESULTS")
                print("=" * 40)
                print()

                validated_findings = web_check["validation"]["validated_findings"]

                # Handle scans that generated no findings
                if not validated_findings:
                    print("No findings required validation.\n")

                else:
                    # Display each validated finding
                    for item in validated_findings:
                        print(f"Header : {item['header']}")
                        print(f"Finding Status : {item['finding_status']}")
                        print(f"Validation Status : {item['validation_status']}")
                        print(f"Reason : {item['reason']}\n")

        except ValueError as error:
            print(error)
            sys.exit(1)

                
                
        except ValueError as error:
            print(error)
            sys.exit(1)
        except Exception:
            logger.exception("An unexpected error occurred while running the reconnaissance module")
            print("An error occurred. Check logs/zephyr.log")
            sys.exit(1)