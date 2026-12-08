from modules.target import validate_target
import ipaddress
import pytest

def test_valid_target():
    result = validate_target("127.0.0.1")

    assert result == ipaddress.IPv4Address("127.0.0.1")


def test_invalid_target():
    with pytest.raises(ValueError):
        validate_target("hello")


def test_missing_target():
    with pytest.raises(ValueError):
        validate_target(None)


def test_out_of_scope_target():
    with pytest.raises(ValueError):
        validate_target("8.8.8.8")


def test_ipv6_target():
    with pytest.raises(ValueError):
        validate_target("::1")

# --------------------------------------------------
# Authorized Target Validation Tests
# --------------------------------------------------

def test_private_target_blocked_by_default():
    """Private lab addresses require explicit authorization."""

    with pytest.raises(ValueError, match="scope"):
        validate_target("192.168.1.10")


# --------------------------------------------------
# Explicitly authorized RFC 1918 hosts
# --------------------------------------------------

@pytest.mark.parametrize(
    "address",
    [
        "192.168.1.10",
        "10.20.30.40",
        "172.16.4.5",
        "172.31.255.254"
    ]
)
def test_exact_private_host_authorized(address):
    """All three RFC 1918 ranges support exact host entries."""

    result = validate_target(
        address,
        allowed_networks=[f"{address}/32"]
    )

    assert result == ipaddress.IPv4Address(address)


# --------------------------------------------------
# Authorizing one host must not authorize its subnet
# --------------------------------------------------

def test_only_specified_host_is_authorized():
    allowed_scope = [
        "127.0.0.0/8",
        "192.168.56.10/32"
    ]

    result = validate_target(
        "192.168.56.10",
        allowed_scope
    )

    assert result == ipaddress.IPv4Address(
        "192.168.56.10"
    )

    with pytest.raises(ValueError, match="scope"):
        validate_target(
            "192.168.56.11",
            allowed_scope
        )


# --------------------------------------------------
# Preserve default loopback-only behavior
# --------------------------------------------------

def test_explicit_scope_does_not_change_default():
    """Authorization from one call never changes another."""

    result = validate_target("127.0.0.1")

    assert result == ipaddress.IPv4Address("127.0.0.1")

    result = validate_target("127.1.2.3", [])

    assert result == ipaddress.IPv4Address("127.1.2.3")

    # The previous authorized scope is not remembered.
    with pytest.raises(ValueError):
        validate_target("192.168.56.10")


# --------------------------------------------------
# Broad scopes must be rejected
# --------------------------------------------------

@pytest.mark.parametrize(
    "network",
    [
        "192.168.56.0/24",
        "10.0.0.0/8",
        "172.16.0.0/12",
        "0.0.0.0/0",
        "127.0.0.0/16"
    ]
)
def test_broad_scope_rejected(network):
    """Reject broad networks except the default loopback /8."""

    with pytest.raises(ValueError):
        validate_target(
            "127.0.0.1",
            [network]
        )


# --------------------------------------------------
# Non-RFC 1918 addresses cannot be authorized
# --------------------------------------------------

@pytest.mark.parametrize(
    "address",
    [
        "8.8.8.8",       # Public address
        "192.0.2.5",     # Documentation address
        "100.64.0.5",    # Shared address space
        "169.254.1.5"    # Link-local address
    ]
)
def test_non_rfc1918_scope_rejected(address):
    """Only loopback and RFC 1918 lab hosts are permitted."""

    with pytest.raises(ValueError):
        validate_target(
            address,
            [f"{address}/32"]
        )


# --------------------------------------------------
# Malformed scope entries must be rejected
# --------------------------------------------------

@pytest.mark.parametrize(
    "scope",
    [
        ["not-a-network"],
        ["192.168.56.999/32"],
        ["::1/128"],
        [123],
        [None],
        "192.168.56.10/32",
        ["192.168.56.10/24"]
    ]
)
def test_invalid_scope_rejected(scope):
    """Malformed and incorrectly typed scopes are rejected."""

    with pytest.raises(ValueError):
        validate_target(
            "127.0.0.1",
            scope
        )


# --------------------------------------------------
# Empty scope must not authorize new hosts
# --------------------------------------------------

def test_empty_scope_still_loopback_only():

    with pytest.raises(ValueError):
        validate_target(
            "192.168.56.10",
            []
        )

# --------------------------------------------------
# Phase 7 - Explicit CIDR Notation
# --------------------------------------------------

@pytest.mark.parametrize(
    "scope",
    [
        ["192.168.56.10"],
        ["10.20.30.40"],
        [
            "192.168.56.10/32",
            "192.168.56.11"
        ]
    ]
)
def test_authorized_scope_requires_explicit_prefix(scope):
    with pytest.raises(ValueError, match="CIDR prefix"):
        validate_target(
            "127.0.0.1",
            allowed_networks=scope
        )
