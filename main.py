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
    parser.add_argument("--module", choices=["recon"])
    parser.add_argument("--target")
    parser.add_argument("--ports", default="8000")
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
    validated_target = validate_target(args.target)

    if args.module == "recon":
        try:
            port_range = parse_port_spec(args.ports)

            run_recon(validated_target, port_range)

        except ValueError as error:
            print(error)
            sys.exit(1)
        except Exception:
            logger.exception("An unexpected error occurred while running the reconnaissance module")
            print("An error occurred. Check logs/zephyr.log")
            sys.exit(1)
    elif args.module == "web":
        try:
            port_range = parse_port_spec(args.ports)

            if port_range != 1:
                port_range = port_range[0]
                raise ValueError(
                    "Web security checks require exactly one port"
                )
            web_check = check_web_security(validated_target, port_range,True)

            if "error" in web_check:
                print(f"Error occured : {web_check["error"]}")
            else:
                print(f"Target : {validated_target}")
                print(f"Port : {port_range[0]}")

                for header, value in web_check["security_headers"]["present"].items():
                    print(f"{header} : {value}")                

                for header, assessment in web_check["assessments"].items():
                    print(f"{header} : {assessment['status']}")
                    print(f"Reason : {assessment['reason']}")
                
        except ValueError as error:
            print(error)
            sys.exit(1)
        except Exception:
            logger.exception("An unexpected error occurred while running the reconnaissance module")
            print("An error occurred. Check logs/zephyr.log")
            sys.exit(1)