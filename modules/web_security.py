
import http.client
from modules.target import validate_target


RECOMMENDED_HEADERS = {
    "content-security-policy": "Content-Security-Policy",
    "x-content-type-options": "X-Content-Type-Options",
    "x-frame-options": "X-Frame-Options",
    "referrer-policy": "Referrer-Policy",
    "permissions-policy": "Permissions-Policy",
}


def analyze_security_headers(headers, *, use_https=False):
    pairs = headers.items() if hasattr(headers, "items") else headers

    normalized = {
        str(name).strip().lower(): str(value).strip()
        for name, value in pairs
        if value is not None
    }

    expected = dict(RECOMMENDED_HEADERS)

    if use_https:
        expected["strict-transport-security"] = (
            "Strict-Transport-Security"
        )

    present = {}
    missing = []

    for key, display_name in expected.items():
        value = normalized.get(key, "")

        if value:
            present[display_name] = value
        else:
            missing.append(display_name)

    return {
        "present": present,
        "missing": missing
    }


def check_web_security(target, port, *, use_https=False):
    valid_target = str(validate_target(target))

    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError(
            "Port must be an integer between 1 and 65535"
        )

    if type(use_https) is not bool:
        raise ValueError("use_https must be True or False")

    protocol = "https" if use_https else "http"

    result = {
        "target": valid_target,
        "port": port,
        "protocol": protocol
    }

    connection = None

    try:
        connection_type = (
            http.client.HTTPSConnection
            if use_https
            else http.client.HTTPConnection
        )

        connection = connection_type(
            valid_target,
            port,
            timeout=2
        )

        connection.request("HEAD", "/")

        response = connection.getresponse()

        result["status"] = response.status

        result["security_headers"] = analyze_security_headers(
            response.getheaders(),
            use_https=use_https
        )

    except (OSError, http.client.HTTPException) as error:
        result["error"] = f"HTTP request failed: {error}"

    finally:
        if connection is not None:
            connection.close()

    return result
