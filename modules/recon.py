import logging
import socket
from modules.target import validate_target

logger = logging.getLogger(__name__)

def run_recon(target):
    logger.info("Reconnaissance module started")
    print(f"Target IP : {target}")
    port_check = check_tcp_port(target, 8000)
    
    if port_check == True:
        print("Port 8000: OPEN")
    else:
        print("Port 8000: Connection failed")

    logger.info("Reconnaissance module finished")

def check_tcp_port(target, port):
    if 1 <= port <= 65535:
        pass
    else:
        raise ValueError(f"{port} is not within the range of available ports")

    valid_target = str(validate_target(target))

    try:
        with socket.create_connection(
            (valid_target, port),
            timeout=1
        ) as connection:
            return True
    except (ValueError, TypeError, ConnectionRefusedError, TimeoutError, OSError):
        return False
