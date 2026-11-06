from modules.recon import run_recon
import ipaddress

def test_recon_initialization(capsys):
    test_ip = ipaddress.ip_address("127.0.0.1")
    run_recon(test_ip)

    captured = capsys.readouterr()

    assert "Reconnaissance module initialized" in captured.out