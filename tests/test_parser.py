import pytest

from main import setup_parser, validate_export_options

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

# --------------------------------------------------
# Phase 5 Task 5 - CLI export argument tests
# --------------------------------------------------

@pytest.mark.parametrize(
    "report_format",
    ["json", "text"]
)
def test_valid_report_formats(report_format):
    parser = setup_parser()

    args = parser.parse_args([
        "--module", "web",
        "--target", "127.0.0.1",
        "--ports", "8000",
        "--format", report_format,
        "--output", "reports/scan_report.txt"
    ])

    validate_export_options(parser, args)

    assert args.format == report_format
    assert args.output == "reports/scan_report.txt"


def test_unsupported_report_format():
    parser = setup_parser()

    with pytest.raises(SystemExit) as error:
        parser.parse_args([
            "--format", "xml"
        ])

    assert error.value.code == 2


def test_format_without_output(capsys):
    parser = setup_parser()

    args = parser.parse_args([
        "--module", "web",
        "--target", "127.0.0.1",
        "--format", "json"
    ])

    with pytest.raises(SystemExit) as error:
        validate_export_options(parser, args)

    assert error.value.code == 2

    captured = capsys.readouterr()
    assert (
        "--format and --output must be specified together"
        in captured.err
    )


def test_output_without_format(capsys):
    parser = setup_parser()

    args = parser.parse_args([
        "--module", "recon",
        "--target", "127.0.0.1",
        "--output", "reports/recon.json"
    ])

    with pytest.raises(SystemExit) as error:
        validate_export_options(parser, args)

    assert error.value.code == 2

    captured = capsys.readouterr()
    assert (
        "--format and --output must be specified together"
        in captured.err
    )


def test_export_arguments_optional():
    parser = setup_parser()

    args = parser.parse_args([
        "--module", "recon",
        "--target", "127.0.0.1",
        "--ports", "8000"
    ])

    validate_export_options(parser, args)

    assert args.format is None
    assert args.output is None


def test_empty_output_path_rejected():
    parser = setup_parser()

    args = parser.parse_args([
        "--module", "web",
        "--target", "127.0.0.1",
        "--format", "json",
        "--output", "   "
    ])

    with pytest.raises(SystemExit) as error:
        validate_export_options(parser, args)

    assert error.value.code == 2


def test_export_requires_module():
    parser = setup_parser()

    args = parser.parse_args([
        "--format", "text",
        "--output", "reports/report.txt"
    ])

    with pytest.raises(SystemExit) as error:
        validate_export_options(parser, args)

    assert error.value.code == 2

# --------------------------------------------------
# CLI Authorized Scope Argument Tests
# --------------------------------------------------

def test_authorized_scope_defaults_to_none():
    parser = setup_parser()

    args = parser.parse_args([
        "--module", "recon",
        "--target", "127.0.0.1",
        "--ports", "8000"
    ])

    assert args.authorized_scope is None


def test_single_authorized_host_argument():
    parser = setup_parser()

    args = parser.parse_args([
        "--module", "recon",
        "--target", "192.168.56.10",
        "--ports", "8000",
        "--authorized-scope", "192.168.56.10/32"
    ])

    assert args.authorized_scope == [
        "192.168.56.10/32"
    ]


def test_repeated_authorized_scope_arguments():
    parser = setup_parser()

    args = parser.parse_args([
        "--module", "web",
        "--target", "192.168.56.10",
        "--ports", "8000",
        "--authorized-scope", "192.168.56.10/32",
        "--authorized-scope", "192.168.56.11/32"
    ])

    assert args.authorized_scope == [
        "192.168.56.10/32",
        "192.168.56.11/32"
    ]


def test_authorized_scope_requires_value():
    parser = setup_parser()

    with pytest.raises(SystemExit) as error:
        parser.parse_args([
            "--module", "recon",
            "--target", "127.0.0.1",
            "--authorized-scope"
        ])

    assert error.value.code == 2
