from modules.ports import parse_port_spec
import pytest

def test_valid_port_range():
    result = parse_port_spec("8000-8002")

    assert result == [8000, 8001, 8002]

def test_valid_single_port():
    result = parse_port_spec("8000")

    assert result == [8000]

@pytest.mark.parametrize("port_input", [
    "8000-8010",
    "9000-8000",
    "8000-8002-9000",
    "hello",
    "70000"
])
def test_invalid_port_input(port_input):
    with pytest.raises(ValueError):
        parse_port_spec(port_input)