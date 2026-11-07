from modules import recon
import ipaddress

def test_recon_initialization(monkeypatch, capsys):

    def fake_port_check(target, port):
        return True

    monkeypatch.setattr(
        recon,
        "check_tcp_port",
        fake_port_check
    )

    test_ip = ipaddress.ip_address("127.0.0.1")

    recon.run_recon(test_ip, [8000])

    captured = capsys.readouterr()

    assert "Port 8000: OPEN" in captured.out