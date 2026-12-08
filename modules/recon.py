import logging
import socket
from modules.target import validate_target
from modules.services import probe_http_service

logger = logging.getLogger(__name__)

def run_recon(target, ports, *, allowed_networks=None):
    """Scan selected ports sequentially and preserve details."""

    validated_target = validate_target(
        target,
        allowed_networks=allowed_networks
    )

    if len(ports) > 10:
        raise ValueError(
            "A maximum of 10 ports may be scanned"
        )

    # Preserve existing call signatures when no scope
    # has been supplied.
    scope_options = (
        {"allowed_networks": allowed_networks}
        if allowed_networks is not None
        else {}
    )

    recon_results = {
        "target": str(validated_target),
        "ports": []
    }

    logger.info("Reconnaissance module started")
    print(f"Target IP : {validated_target}\n")

    for port in ports:
        # The TCP function independently revalidates scope.
        port_check = check_tcp_port(
            validated_target,
            port,
            **scope_options
        )

        state = port_check["state"]

        port_results = {
            "port": port,
            "state": state,
            "service": None
        }

        if state == "open":
            print(f"Port {port}: OPEN")

            # TCP is reachable, but HTTP may still fail.
            service_info = probe_http_service(
                validated_target,
                port,
                **scope_options
            )

            if "error" in service_info:
                port_results["error"] = service_info["error"]

                print(
                    f"Service Unknown : {service_info['error']}"
                )

            else:
                port_results["service"] = {
                    "name": service_info["service"],
                    "status": service_info["status"],
                    "server": service_info["header"]
                }

                print(f"Service : {service_info['service']}")
                print(f"Status : {service_info['status']}")
                print(f"Header : {service_info['header']}")

        elif state in ("closed", "timeout", "error"):
            reason = port_check.get("reason")

            if reason:
                # TCP errors and HTTP service errors are
                # separate kinds of evidence.
                port_results["connection_error"] = reason

            print(f"Port {port}: {state.upper()}")

            if reason:
                print(f"Connection Detail : {reason}")

        else:
            raise ValueError(
                f"Unsupported TCP state: {state}"
            )

        recon_results["ports"].append(port_results)
        print("")

    logger.info("Reconnaissance module finished")

    return recon_results


def check_tcp_port(target, port, *, allowed_networks=None):
    """Return a structured TCP connection result.

    States:
        open    - TCP connection established
        closed  - TCP connection refused
        timeout - TCP connection timed out
        error   - Other network failure

    Scope validation happens before any connection attempt.
    """

    if type(port) is not int:
        raise ValueError("Port must be an integer")

    if not 1 <= port <= 65535:
        raise ValueError(
            "Port must be between 1 and 65535"
        )

    # Revalidate scope at the connection boundary.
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
        ):
            return {
                "state": "open",
                "reason": None
            }

    except ConnectionRefusedError:
        return {
            "state": "closed",
            "reason": "TCP connection refused"
        }

    except TimeoutError:
        return {
            "state": "timeout",
            "reason": "TCP connection timed out"
        }

    except OSError as error:
        return {
            "state": "error",
            "reason": f"TCP connection error: {error}"
        }

