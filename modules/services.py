import http.client
from modules.target import validate_target


def probe_http_service(target, port, *, allowed_networks=None):
    # Revalidate the address before creating an HTTP connection.
    valid_target = str(
        validate_target(
            target,
            allowed_networks=allowed_networks
        )
    )

    if type(port) is not int:
        raise ValueError("Port must be an integer")

    if not 1 <= port <= 65535:
        raise ValueError("Port must be between 1 and 65535")

    connection = http.client.HTTPConnection(
        valid_target,
        port,
        timeout=2
    )
    service_info = {}

    try:
        connection.request("HEAD", "/")

        response = connection.getresponse()
        status = response.status
        header = response.getheader("Server", "Not Provided")

        service_info['service'] = "HTTP"
        service_info['status'] = status
        service_info['header'] = header

    except TimeoutError:
        service_info['error'] = "Connection timed out"

    except ConnectionRefusedError:
        service_info['error'] = "Connection refused"

    except http.client.RemoteDisconnected:
        service_info["error"] = (
            "Server disconnected before sending "
            "an HTTP response"
        )
        
    except ConnectionResetError:
        service_info['error'] = "Connection reset by server"

    except http.client.HTTPException as error:
        service_info['error'] = f"HTTP error: {error}"

    except OSError as error:
        service_info['error'] = f"Network error: {error}"


    finally:
        connection.close()

    return service_info
