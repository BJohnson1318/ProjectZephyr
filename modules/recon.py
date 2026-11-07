import logging
import socket
from modules.target import validate_target

logger = logging.getLogger(__name__)

def run_recon(target, ports):
    logger.info("Reconnaissance module started")
    print(f"Target IP : {target}")

    for port in range(ports):
        port_check = check_tcp_port(target, port)

        if port_check == True:
            print(f"Port {port}: OPEN")
        else:
            print(f"Port {port}: Connection failed")

    logger.info("Reconnaissance module finished")

def check_tcp_port(target, port):
    if type(port) is not int:
        raise ValueError(f"{port} is required to be an Integer")
    else:
        if not 1 <= port <= 65535:
            raise ValueError(f"{port} is not within the range of available ports")

    valid_target = str(validate_target(target))

    try:
        with socket.create_connection(
            (valid_target, port),
            timeout=1
        ) as connection:
            return True
    except OSError:
        return False
