from agents.osv_report import format_osv_report


def test_report_explains_findings_and_no_match_counts():
    report = format_osv_report({
        "repository": "owner/repo",
        "manifests": ["requirements.txt"],
        "skipped": [],
        "scan": {
            "checked": 3,
            "findings": [
                {
                    "ecosystem": "PyPI",
                    "package": "flask",
                    "version": "1.0.0",
                    "advisory": {"id": "GHSA-1234", "summary": "Test issue"},
                },
                {
                    "ecosystem": "PyPI",
                    "package": "flask",
                    "version": "1.0.0",
                    "advisory": {"id": "GHSA-1234", "summary": "Duplicate record"},
                },
            ],
        },
    })

    assert "Exact package versions checked:** 3" in report
    assert "Packages with OSV findings:** 1" in report
    assert "Packages with no matching OSV finding:** 2" in report
    assert "Distinct package/advisory records:** 1" in report
    assert "OSV checked 3 exact package version(s)" in report
    assert "not guaranteed" in report


def test_report_groups_skipped_entries_by_reason():
    reason = "No exact == version pin was found; dependency was not queried."
    report = format_osv_report({
        "repository": "owner/repo",
        "manifests": ["requirements.txt"],
        "skipped": [
            {"manifest": "requirements.txt", "dependency": "requests", "reason": reason},
            {"manifest": "requirements.txt", "dependency": "numpy", "reason": reason},
            {"manifest": "pyproject.toml", "dependency": "pandas", "reason": "Dependency is not pinned."},
        ],
        "scan": {"checked": 1, "findings": []},
    })

    assert "Dependency entries skipped:** 3" in report
    assert "2 entries — No exact == version pin" in report
    assert "`requests`, `numpy`" in report
    assert "1 entry — Dependency is not pinned." in report


def test_report_explains_when_no_exact_versions_were_checked():
    report = format_osv_report({
        "repository": "owner/repo",
        "manifests": ["pyproject.toml"],
        "skipped": [
            {"manifest": "pyproject.toml", "dependency": "requests", "reason": "Range constraint"}
        ],
        "scan": {"checked": 0, "findings": []},
    })

    assert "No exact package versions were available to query." in report
    assert "those dependencies were not checked against OSV" in report


def test_report_handles_empty_scan_without_claiming_security():
    report = format_osv_report({
        "repository": "owner/repo",
        "manifests": ["requirements.txt"],
        "skipped": [],
        "scan": {"checked": 0, "findings": []},
    })

    assert "without submitting any exact package versions" in report
    assert "No dependency-level security conclusion can be drawn." in report
