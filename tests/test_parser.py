from main import setup_parser

def test_valid_module():
    parser = setup_parser()

    args = parser.parse_args(["--module", "recon"])

    assert args.module == "recon"