from modules.recon import run_recon

def test_recon_initialization(capsys):
    run_recon()

    captured = capsys.readouterr()

    assert "Reconnaissance module initialized" in captured.out