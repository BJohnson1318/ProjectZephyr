"""Target validation for loopback and explicitly authorized lab hosts."""

import ipaddress


# --------------------------------------------------
# Allowed IPv4 networks
# --------------------------------------------------

# Default permitted network.
LOOPBACK_NETWORK = ipaddress.ip_network("127.0.0.0/8")

# RFC 1918 private address ranges.
PRIVATE_NETWORKS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)


# --------------------------------------------------
# Validate target authorization
# --------------------------------------------------

def validate_target(target, allowed_networks=None):
    """Validate a loopback IPv4 target or an authorized lab host.

    Only loopback /8 and individual RFC 1918 /32 hosts
    are permitted.

    A missing scope preserves the loopback-only default.
    """

    # ----------------------------------------------
    # Validate the target
    # ----------------------------------------------

    if not target:
        raise ValueError(
            "A target IP address is required."
        )

    try:
        ip = ipaddress.ip_address(target)

    except (ValueError, TypeError) as error:
        raise ValueError(
            "Invalid IP address format."
        ) from error

    if not isinstance(ip, ipaddress.IPv4Address):
        raise ValueError(
            "Target must be an IPv4 address."
        )

    # ----------------------------------------------
    # Validate the supplied authorization scope
    # ----------------------------------------------

    authorized_networks = []

    if allowed_networks is not None:

        if not isinstance(allowed_networks, (list, tuple)):
            raise ValueError(
                "Authorized scope must be a list or tuple "
                "of CIDR strings"
            )

        for entry in allowed_networks:

            if not isinstance(entry, str) or not entry.strip():
                raise ValueError(
                    "Authorized scope entries must be CIDR strings"
                )

            # Require explicit CIDR notation.
            # A bare IPv4 address must not implicitly become /32.
            if "/" not in entry:
                raise ValueError(
                    "Authorized scope entries must include "
                    "an explicit CIDR prefix"
                )

            try:
                network = ipaddress.ip_network(
                    entry,
                    strict=True
                )

            except ValueError as error:
                raise ValueError(
                    f"Invalid authorized scope entry: {entry!r}"
                ) from error

            # IPv6 scopes are not supported.
            if not isinstance(network, ipaddress.IPv4Network):
                raise ValueError(
                    "Authorized scope must contain IPv4 networks only"
                )

            # Preserve the original loopback /8 exception.
            if network == LOOPBACK_NETWORK:
                authorized_networks.append(network)
                continue

            # Other networks must authorize exactly one host.
            if network.prefixlen != 32:
                raise ValueError(
                    "Only single-host (/32) lab entries are permitted"
                )

            address = network.network_address

            # Accept individual loopback or RFC 1918 hosts.
            if (
                address in LOOPBACK_NETWORK
                or any(
                    address in private
                    for private in PRIVATE_NETWORKS
                )
            ):
                authorized_networks.append(network)

            else:
                raise ValueError(
                    "Authorized scope must be loopback "
                    "or RFC 1918 private IPv4"
                )

    # ----------------------------------------------
    # Check target against the permitted scope
    # ----------------------------------------------

    # Loopback is always allowed.
    if ip in LOOPBACK_NETWORK:
        return ip

    # Additional explicitly authorized lab hosts.
    if any(
        ip in network
        for network in authorized_networks
    ):
        return ip

    # Reject everything outside the permitted scope.
    raise ValueError(
        "The target IP address is not within the scope"
    )
