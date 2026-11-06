import argparse
import logging
import sys
from pathlib import Path
from modules.recon import run_recon
import ipaddress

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
    parser.add_argument('--version', action='version', version='Project Zephyr v0.0.1')
    parser.add_argument('--module', choices=["recon"])
    parser.add_argument('--target')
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

def validate_target(target):
    allowwed_network = ipaddress.ip_network("127.0.0.0/8")

    if not target:
        raise ValueError("A target IP address is required.") 

    try:
        ip = ipaddress.ip_address(target)
    except ValueError:
        raise ValueError("Invalid IP address format.")

    if not isinstance(ip, ipaddress.IPv4Address):
        raise ValueError("Target must be can IPv4 address.")

    if ip not in allowwed_network:
        raise ValueError("The target IP address is not within the scope")

    return ip


if __name__ == "__main__":
    parser = setup_parser()
    args = parser.parse_args()
    setup_logging()
    logger = logging.getLogger(__name__)
    logger.info("Project Zephyr initialized")
    banner()
    if args.module == "recon":
        try:
            validated_target = validate_target(args.target)
            run_recon(validated_target)
        except ValueError as error:
            print(error)
            sys.exit(1)
        except Exception:
            logger.exception("An unexpected error occurred while running the reconnaissance module")
            print("An error occurred. Check logs/zephyr.log")
            sys.exit(1)
            