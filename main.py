# This creates the head banner of the project
def banner():
    for x in range(40):
        print("=", end="")
    print()
    print("            PROJECT ZEPHYR")
    print("     Penetration Testing Framework")
    for x in range(40):
        print("=", end="")
    print()

if __name__ == "__main__":
    banner()