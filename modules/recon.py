import logging
import socket
from main import validate_target

logger = logging.getLogger(__name__)

def run_recon(target):
    logger.info("Reconnaissance module started")
    print(f"Target IP : {target}")
    logger.info("Reconnaissance module finished")

def check_tcp_port(target, port):
    if 1 <= port <= 65535:
        pass
    else:
        raise ValueError(f"{port} is not within the range of available ports")

    validate_target(target)

    try:
        with socket.create_connection(
            (target, port),
            timeout=1
        ) as connection:
            return True
    except (ValueError, TypeError, ConnectionRefusedError, TimeoutError, OSError) as error:
        print(f"Connection failed: {error}")
