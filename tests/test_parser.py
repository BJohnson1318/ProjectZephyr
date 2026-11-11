from main import setup_parser

def test_valid_module():
    parser = setup_parser()

    args = parser.parse_args(["--module", "recon"])

    assert args.module == "recon"

def test_web_module_parser():
    parser = setup_parser()

    args = parser.parse_args([
        "--module", "web",
        "--target", "127.0.0.1",
        "--ports", "8000",
        "--https"
    ])

    assert args.module == "web"
    assert args.https is True

def test_https_defaults_to_false():
    parser = setup_parser()

    args = parser.parse_args([
        "--module", "web",
        "--target", "127.0.0.1"
    ])

    assert args.https is False