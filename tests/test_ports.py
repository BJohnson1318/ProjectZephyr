from modules.ports import parse_port_spec

def test_valid_port_range():
    result = parse_port_spec("8000-8002")

    assert result == [8000, 8001, 8002]

def test_valid_single_port():
    result = parse_port_spec("8000")

    assert result == [8000]