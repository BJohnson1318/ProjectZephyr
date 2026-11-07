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