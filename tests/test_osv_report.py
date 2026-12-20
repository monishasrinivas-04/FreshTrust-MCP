from agents.osv_report import format_osv_report


def test_partial_assessment_reports_coverage_and_skipped_entries():
    result = {
        "repository": "google/GNM",
        "manifests": ["pyproject.toml"],
        "packages": [{"name": "flask", "version": "3.0.0", "ecosystem": "PyPI"}],
        "skipped": [
            {"manifest": "pyproject.toml", "dependency": "numpy", "reason": "Not exact."},
            {"manifest": "pyproject.toml", "dependency": "pandas", "reason": "Not exact."},
        ],
        "scan": {"checked": 1, "findings": []},
    }
    report = format_osv_report(result)
    assert "**Assessment status:** **Partial**" in report
    assert "**Assessment coverage:** 33.3%" in report
    assert "2 entr(y/ies)" in report
    assert "OSV checked 1 of 3" in report


def test_complete_assessment_is_explicit():
    result = {
        "repository": "example/project",
        "manifests": ["requirements.txt"],
        "packages": [{"name": "flask", "version": "3.0.0", "ecosystem": "PyPI"}],
        "skipped": [],
        "scan": {"checked": 1, "findings": []},
    }
    report = format_osv_report(result)
    assert "**Assessment status:** **Complete**" in report
    assert "**Assessment coverage:** 100.0%" in report
    assert "No dependency entries were skipped." in report


def test_zero_packages_is_not_reported_as_clean_scan():
    result = {
        "repository": "example/project",
        "manifests": ["pyproject.toml"],
        "packages": [],
        "skipped": [],
        "scan": {"checked": 0, "findings": []},
    }
    report = format_osv_report(result)
    assert "No dependencies identified" in report
    assert "No dependency entries were identified" in report
