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


def test_osv_aliases_are_counted_once_but_all_ids_are_displayed():
    result = {
        "repository": "example/project",
        "manifests": ["uv.lock"],
        "packages": [{"name": "anyio", "version": "4.12.1", "ecosystem": "PyPI"}],
        "skipped": [],
        "scan": {"checked": 1, "findings": [
            {"package": "anyio", "version": "4.12.1", "ecosystem": "PyPI",
             "advisory": {"id": "GHSA-example-1234", "aliases": ["PYSEC-2026-1234"], "summary": "Same issue."}},
            {"package": "anyio", "version": "4.12.1", "ecosystem": "PyPI",
             "advisory": {"id": "PYSEC-2026-1234", "aliases": ["GHSA-example-1234"], "summary": "Same issue."}},
        ]},
    }
    report = format_osv_report(result)
    assert "**Distinct package/advisory records:** 1" in report
    assert report.count("#### GHSA-example-1234") == 1
    assert "`GHSA-example-1234`" in report
    assert "`PYSEC-2026-1234`" in report


def test_unrelated_advisories_are_not_merged_by_matching_summary():
    result = {
        "repository": "example/project",
        "manifests": ["uv.lock"],
        "packages": [{"name": "anyio", "version": "4.12.1", "ecosystem": "PyPI"}],
        "skipped": [],
        "scan": {"checked": 1, "findings": [
            {"package": "anyio", "version": "4.12.1", "ecosystem": "PyPI",
             "advisory": {"id": "GHSA-one-1234", "summary": "Similar summary."}},
            {"package": "anyio", "version": "4.12.1", "ecosystem": "PyPI",
             "advisory": {"id": "GHSA-two-5678", "summary": "Similar summary."}},
        ]},
    }
    report = format_osv_report(result)
    assert "**Distinct package/advisory records:** 2" in report
