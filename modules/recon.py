import logging
import socket
from modules.target import validate_target
from modules.services import probe_http_service

logger = logging.getLogger(__name__)

def run_recon(target, ports):
    recon_results = {
        "target": str(target),
        "ports": []
    }

    logger.info("Reconnaissance module started")
    print(f"Target IP : {target}\n")

    for port in ports:
        port_results = {
            "Port" : port,
            "State" : "Connection Failed",
            "Service" : None
        }
        port_check = check_tcp_port(target, port)
        port_results["Port"] = port


        if port_check:
            port_results["State"] = "open"

            print(f"Port {port}: OPEN")

            service_info = probe_http_service(target, port)

            if "error" not in service_info.keys():
                port_results["Service"] = {
                    "Name" : service_info['service'],
                    "Status" : service_info['status'],
                    "Server" : service_info['header']
                }

                print(f"Service : {service_info['service']}")
                print(f"Status : {service_info['status']}")
                print(f"Header : {service_info['header']}")
            elif "error" in service_info:
                port_results["Error"] = service_info['error']
                
                print(f"Service Unknown : {service_info['error']}")

        else:
            print(f"Port {port}: Connection failed")

        recon_results["ports"].append(port_results)
        print("")
    logger.info("Reconnaissance module finished")
    return recon_results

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
