import ipaddress

def validate_target(target):
    allowed_network = ipaddress.ip_network("127.0.0.0/8")

    if not target:
        raise ValueError("A target IP address is required.") 

    try:
        ip = ipaddress.ip_address(target)
    except ValueError:
        raise ValueError("Invalid IP address format.")

    if not isinstance(ip, ipaddress.IPv4Address):
        raise ValueError("Target must be an IPv4 address.")

    if ip not in allowed_network:
        raise ValueError("The target IP address is not within the scope")

    return ip