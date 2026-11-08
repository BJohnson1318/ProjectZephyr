import ipaddress
from modules import recon


def test_recon_initialization(monkeypatch, capsys):

    def fake_port_check(target, port):
        return True

    def fake_http_probe(target, port):
        return {
            "service": "HTTP",
            "status": 200,
            "header": "TestServer"
        }

    monkeypatch.setattr(
        recon,
        "check_tcp_port",
        fake_port_check
    )

    monkeypatch.setattr(
        recon,
        "probe_http_service",
        fake_http_probe
    )

    test_ip = ipaddress.ip_address("127.0.0.1")

    recon.run_recon(test_ip, [8000])

    captured = capsys.readouterr()

    assert "Port 8000: OPEN" in captured.out
    assert "HTTP" in captured.out
    assert "200" in captured.out
    assert "TestServer" in captured.out
