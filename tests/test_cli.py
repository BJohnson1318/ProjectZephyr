
from main import display_validation_results


# --------------------------------------------------
# Supported validation output
# --------------------------------------------------

def test_display_supported_finding(capsys):
    validation = {
        "validated_findings": [
            {
                "header": "Content-Security-Policy",
                "finding_status": "missing",
                "validation_status": "supported",
                "reason": "Missing header confirmed"
            }
        ]
    }

    display_validation_results(validation)

    captured = capsys.readouterr()

    assert "FINDING VALIDATION RESULTS" in captured.out
    assert "Header : Content-Security-Policy" in captured.out
    assert "Finding Status : missing" in captured.out
    assert "Validation Status : supported" in captured.out
    assert "Reason : Missing header confirmed" in captured.out
    assert "Validation Error" not in captured.out


# --------------------------------------------------
# Contradicted validation output
# --------------------------------------------------

def test_display_contradicted_finding(capsys):
    validation = {
        "validated_findings": [
            {
                "header": "X-Content-Type-Options",
                "finding_status": "review",
                "validation_status": "contradicted",
                "reason": "Finding does not match assessment evidence"
            }
        ]
    }

    display_validation_results(validation)

    captured = capsys.readouterr()

    assert "Header : X-Content-Type-Options" in captured.out
    assert "Finding Status : review" in captured.out
    assert "Validation Status : contradicted" in captured.out
    assert (
        "Reason : Finding does not match assessment evidence"
        in captured.out
    )


# --------------------------------------------------
# Inconclusive validation output
# --------------------------------------------------

def test_display_inconclusive_finding(capsys):
    validation = {
        "validated_findings": [
            {
                "header": "Referrer-Policy",
                "finding_status": "missing",
                "validation_status": "inconclusive",
                "reason": "Insufficient evidence"
            }
        ]
    }

    display_validation_results(validation)

    captured = capsys.readouterr()

    assert "Header : Referrer-Policy" in captured.out
    assert "Finding Status : missing" in captured.out
    assert "Validation Status : inconclusive" in captured.out
    assert "Reason : Insufficient evidence" in captured.out


# --------------------------------------------------
# Empty validation results
# --------------------------------------------------

def test_display_empty_findings(capsys):
    validation = {
        "validated_findings": []
    }

    display_validation_results(validation)

    captured = capsys.readouterr()

    assert "FINDING VALIDATION RESULTS" in captured.out
    assert "No findings required validation." in captured.out
    assert "Validation Error" not in captured.out
    assert "Header :" not in captured.out


# --------------------------------------------------
# Validation error output
# --------------------------------------------------

def test_display_validation_error(capsys):
    validation = {
        "validated_findings": [],
        "error": "Findings data is unavailable or invalid"
    }

    display_validation_results(validation)

    captured = capsys.readouterr()

    assert (
        "Validation Error : Findings data is unavailable or invalid"
        in captured.out
    )

    assert "No findings required validation." not in captured.out
    assert "Header :" not in captured.out


# --------------------------------------------------
# Multiple validation results
# --------------------------------------------------

def test_display_multiple_findings(capsys):
    validation = {
        "validated_findings": [
            {
                "header": "Content-Security-Policy",
                "finding_status": "missing",
                "validation_status": "supported",
                "reason": "Missing header confirmed"
            },
            {
                "header": "X-Content-Type-Options",
                "finding_status": "review",
                "validation_status": "supported",
                "reason": "Review finding confirmed"
            }
        ]
    }

    display_validation_results(validation)

    captured = capsys.readouterr()

    assert "Header : Content-Security-Policy" in captured.out
    assert "Header : X-Content-Type-Options" in captured.out

    assert captured.out.count("Validation Status : supported") == 2
    assert captured.out.count("FINDING VALIDATION RESULTS") == 1


# --------------------------------------------------
# Validation errors take priority over findings
# --------------------------------------------------

def test_display_validation_error_takes_priority(capsys):
    validation = {
        "validated_findings": [
            {
                "header": "Content-Security-Policy",
                "finding_status": "missing",
                "validation_status": "supported",
                "reason": "Missing header confirmed"
            }
        ],
        "error": "Validation failed"
    }

    display_validation_results(validation)

    captured = capsys.readouterr()

    assert "Validation Error : Validation failed" in captured.out
    assert "Header :" not in captured.out
    assert "Validation Status :" not in captured.out
    assert "No findings required validation." not in captured.out
