"""Target validation for loopback and explicitly authorized lab hosts."""

import ipaddress


# Default permitted network.
LOOPBACK_NETWORK = ipaddress.ip_network("127.0.0.0/8")

# RFC 1918 private address ranges.
PRIVATE_NETWORKS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)


def validate_target(target, allowed_networks=None):
    """Validate an IPv4 target against the local or explicit lab scope.

    By default, only 127.0.0.0/8 is permitted.

    An optional list or tuple can add exact (/32) RFC 1918 IPv4
    hosts. The loopback /8 is also accepted as a scope entry.

    Other broad networks and public IPs are rejected,
    even if explicitly supplied.
    """

    # ----------------------------------------------
    # Validate the target
    # ----------------------------------------------

    if not target:
        raise ValueError("A target IP address is required.")

    try:
        ip = ipaddress.ip_address(target)

    except (ValueError, TypeError) as error:
        raise ValueError(
            "Invalid IP address format."
        ) from error

    # IPv6 targets are not supported.
    if not isinstance(ip, ipaddress.IPv4Address):
        raise ValueError(
            "Target must be an IPv4 address."
        )

    # ----------------------------------------------
    # Validate explicitly authorized networks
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

            try:
                network = ipaddress.ip_network(
                    entry,
                    strict=True
                )

            except ValueError as error:
                raise ValueError(
                    f"Invalid authorized scope entry: {entry!r}"
                ) from error

            # IPv6 networks are not supported.
            if not isinstance(network, ipaddress.IPv4Network):
                raise ValueError(
                    "Authorized scope must contain IPv4 networks only"
                )

            # The existing loopback /8 remains permitted.
            if network == LOOPBACK_NETWORK:
                authorized_networks.append(network)
                continue

            # Outside the default loopback /8, only
            # individual hosts are allowed in this phase.
            if network.prefixlen != 32:
                raise ValueError(
                    "Only single-host (/32) lab entries are permitted"
                )

            address = network.network_address

            # Individual loopback or RFC 1918 private hosts.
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
    # Check target against permitted scope
    # ----------------------------------------------

    # Loopback is always allowed.
    if ip in LOOPBACK_NETWORK:
        return ip

    # Additional authorized lab hosts.
    if any(
        ip in network
        for network in authorized_networks
    ):
        return ip

    # Everything else is blocked.
    raise ValueError(
        "The target IP address is not within the scope"
    )
