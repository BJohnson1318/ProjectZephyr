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
    try:
        valid_targets = ["127.0.0.1", "127.0.0.2", "127.0.0.3", "127.0.0.4", "127.0.0.5", "127.0.0.6", "127.0.0.7", "127.0.0.8"]
        ip = ipaddress.ip_address(target)
        if ip in valid_targets:
            return ip
        else:
            raise ValueError("The target IP address is not within the scope")
    except ValueError:
        logger.exception("The target IP address is invalid")  
        print("An error occurred. Check logs/zephyr.log")


if __name__ == "__main__":
    parser = setup_parser()
    args = parser.parse_args()
    setup_logging()
    logger = logging.getLogger(__name__)
    logger.info("Project Zephyr initialized")
    banner()
    if args.module == "recon":
        try:
            run_recon()
        except Exception:
            logger.exception("An unexpected error occurred while running the reconnaissance module")
            print("An error occurred. Check logs/zephyr.log")
            sys.exit(1)
            