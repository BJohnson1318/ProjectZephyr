import logging
import socket
from modules.target import validate_target
from modules.services import probe_http_service

logger = logging.getLogger(__name__)

def run_recon(target, ports, *, allowed_networks=None):
    """Run reconnaissance using the supplied authorization scope."""

    # Validate authorization before beginning the scan.
    validated_target = validate_target(
        target,
        allowed_networks=allowed_networks
    )

    # Preserve the maximum of 10 ports.
    if len(ports) > 10:
        raise ValueError(
            "A maximum of 10 ports may be scanned"
        )

    # Preserve compatibility with existing two-argument
    # probe mocks when no additional scope is provided.
    scope_options = (
        {"allowed_networks": allowed_networks}
        if allowed_networks is not None
        else {}
    )
    recon_results = {
        "target": str(target),
        "ports": []
    }

    logger.info("Reconnaissance module started")
    print(f"Target IP : {target}\n")

    for port in ports:
        port_results = {
            "port" : port,
            "state" : "Connection Failed",
            "service" : None
        }
        port_check = check_tcp_port(
            validated_target,
            port,
            **scope_options
        )

        if port_check:
            port_results["state"] = "open"

            print(f"Port {port}: OPEN")

            service_info = probe_http_service(
                validated_target,
                port,
                **scope_options
            )

            if "error" not in service_info.keys():
                port_results["service"] = {
                    "name" : service_info['service'],
                    "status" : service_info['status'],
                    "server" : service_info['header']
                }

                print(f"Service : {service_info['service']}")
                print(f"Status : {service_info['status']}")
                print(f"Header : {service_info['header']}")
            elif "error" in service_info:
                port_results["error"] = service_info['error']
                
                print(f"Service Unknown : {service_info['error']}")

        else:
            print(f"Port {port}: Connection failed")

        recon_results["ports"].append(port_results)
        print("")
    logger.info("Reconnaissance module finished")
    return recon_results

def check_tcp_port(target, port, *, allowed_networks=None):
    if type(port) is not int:
        raise ValueError(f"{port} is required to be an Integer")
    else:
        if not 1 <= port <= 65535:
            raise ValueError(f"{port} is not within the range of available ports")

    # Authorization is enforced again at the TCP connection boundary.
    valid_target = str(
        validate_target(
            target,
            allowed_networks=allowed_networks
        )
    )

    try:
        with socket.create_connection(
            (valid_target, port),
            timeout=1
        ) as connection:
            return True
    except OSError:
        return False
