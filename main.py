import argparse
from modules.recon import runRecon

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
def setup_parser():
    parser = argparse.ArgumentParser(description="Project Zephyr - Penetration Testing Framework")
    parser.add_argument('--version', action='version', version='Project Zephyr v0.0.1')
    parser.add_argument('--module', choices=["recon"], default=None)
    return parser
if __name__ == "__main__":
    parser = setup_parser()
    args = parser.parse_args()
    banner()
    if args.module == "recon":
        runRecon()