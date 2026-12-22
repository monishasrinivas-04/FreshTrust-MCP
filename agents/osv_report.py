
"""Formatting helpers for OSV dependency assessment reports."""
from __future__ import annotations


def _osv_fixed_versions(advisory: dict) -> list[str]:
    """Extract fixed versions safely from OSV advisory data."""
    fixed = set()

    if not isinstance(advisory, dict):
        return []

    affected_items = advisory.get("affected", [])
    if not isinstance(affected_items, list):
        return []

    for affected in affected_items:
        if not isinstance(affected, dict):
            continue

        ranges = affected.get("ranges", [])
        if not isinstance(ranges, list):
            continue

        for version_range in ranges:
            if not isinstance(version_range, dict):
                continue

            events = version_range.get("events", [])
            if not isinstance(events, list):
                continue

            for event in events:
                if isinstance(event, dict) and event.get("fixed"):
                    fixed.add(str(event["fixed"]))

    return sorted(fixed)


def format_osv_report(result: dict) -> str:
    """Render OSV findings and distinguish full from partial assessment."""

    if not isinstance(result, dict):
        result = {}

    scan = result.get("scan", {})
    if not isinstance(scan, dict):
        scan = {}

    findings = scan.get("findings", [])
    if not isinstance(findings, list):
        findings = []

    packages = result.get("packages", [])
    if not isinstance(packages, list):
        packages = []

    skipped = result.get("skipped", [])
    if not isinstance(skipped, list):
        skipped = []

    manifests = result.get("manifests", [])
    if not isinstance(manifests, list):
        manifests = []

    unretrieved = result.get("unretrieved", [])
    if not isinstance(unretrieved, list):
        unretrieved = []
    unretrieved = [item for item in unretrieved if isinstance(item, dict)]

    try:
        checked = max(0, int(scan.get("checked", 0) or 0))
    except (TypeError, ValueError):
        checked = 0

    # Ignore malformed records rather than allowing the report to crash.
    valid_packages = [
        item for item in packages if isinstance(item, dict)
    ]
    valid_skipped = [
        item for item in skipped if isinstance(item, dict)
    ]
    valid_findings = [
        item for item in findings if isinstance(item, dict)
    ]

    package_count = len(valid_packages)
    skipped_count = len(valid_skipped)

    # Packages are already deduplicated by the dependency parser.
    total_entries = package_count + skipped_count

    # Coverage represents successfully checked unique packages relative
    # to all identified queryable and skipped dependency entries.
    checked_for_coverage = min(checked, package_count)

    coverage = (
        checked_for_coverage / total_entries * 100.0
        if total_entries
        else 0.0
    )

    vulnerable_packages = set()
    distinct_records = set()

    for item in valid_findings:
        ecosystem = item.get("ecosystem")
        package = item.get("package")
        version = item.get("version")

        if not all((ecosystem, package, version)):
            continue

        package_key = (
            str(ecosystem),
            str(package),
            str(version),
        )
        vulnerable_packages.add(package_key)

        advisory = item.get("advisory", {})
        if not isinstance(advisory, dict):
            advisory = {}

        distinct_records.add(
            (*package_key, advisory.get("id") or "Unknown ID")
        )

    no_match = max(
        0,
        checked_for_coverage - len(vulnerable_packages),
    )

    # A scan is complete only if every unique package was checked
    # and no dependencies were skipped.
    if unretrieved:
        assessment = "Partial"
    elif total_entries == 0:
        assessment = "No dependencies identified"
    elif skipped_count == 0 and checked == package_count:
        assessment = "Complete"
    else:
        assessment = "Partial"

    repository = result.get("repository", "Unknown repository")

    lines = [
        "## OSV dependency vulnerability report",
        f"**Repository:** `{repository}`",
        f"**Assessment status:** **{assessment}**",
        "",
        f"- **Dependency manifests retrieved:** {len(manifests)}",
        f"- **Dependency entries identified:** {total_entries}",
        f"- **Exact package versions checked:** {checked}",
        f"- **Assessment coverage:** {coverage:.1f}%",
        f"- **Packages with OSV findings:** {len(vulnerable_packages)}",
        f"- **Packages with no matching OSV finding:** {no_match}",
        f"- **Distinct package/advisory records:** {len(distinct_records)}",
        f"- **Dependency entries skipped:** {skipped_count}",
        "",
        "### Dependency manifests",
    ]

    lines.extend(
        f"- `{path}`"
        for path in manifests
    )

    if unretrieved:
        lines.extend(["", "### Manifests or directories not retrieved"])
        lines.extend(
            f"- `{item.get('path', 'unknown')}`: {item.get('reason', 'No reason supplied.')}"
            for item in unretrieved[:20]
        )
        if len(unretrieved) > 20:
            lines.append(f"- {len(unretrieved) - 20} more not listed.")

    # Display vulnerability findings without duplicate advisory records.
    if valid_findings:
        lines.extend(["", "### Vulnerabilities"])
        seen = set()

        for item in valid_findings:
            ecosystem = item.get("ecosystem")
            package = item.get("package")
            version = item.get("version")

            if not all((ecosystem, package, version)):
                continue

            advisory = item.get("advisory", {})
            if not isinstance(advisory, dict):
                advisory = {}

            vulnerability_id = advisory.get("id") or "Unknown ID"

            key = (
                ecosystem,
                package,
                version,
                vulnerability_id,
            )

            if key in seen:
                continue

            seen.add(key)

            summary = (
                advisory.get("summary")
                or "No summary supplied by OSV."
            )
            summary = str(summary).replace("\n", " ")

            lines.extend([
                f"#### {vulnerability_id} — `{package}=={version}`",
                f"- **Ecosystem:** {ecosystem}",
                f"- **Summary:** {summary[:500]}",
            ])

            fixed = _osv_fixed_versions(advisory)

            if fixed:
                fixed_text = ", ".join(
                    f"`{version}`" for version in fixed
                )
                lines.append(
                    f"- **Fixed version(s) reported:** {fixed_text}"
                )

            references = advisory.get("references", [])

            if not isinstance(references, list):
                references = []

            reference_urls = [
                ref.get("url")
                for ref in references
                if isinstance(ref, dict) and ref.get("url")
            ]

            if reference_urls:
                lines.append(
                    f"- **References:** [OSV advisory]({reference_urls[0]})"
                )
            elif advisory.get("details_unavailable"):
                lines.append(
                    "- **Advisory details:** OSV returned the ID, "
                    "but full details could not be retrieved."
                )

    # Group skipped dependencies by reason.
    if valid_skipped:
        lines.extend(["", "### Dependencies not checked"])

        grouped = {}

        for item in valid_skipped:
            reason = item.get(
                "reason",
                "No skip reason supplied.",
            )
            grouped.setdefault(str(reason), []).append(item)

        for reason, entries in sorted(
            grouped.items(),
            key=lambda pair: (-len(pair[1]), pair[0]),
        ):
            lines.append(
                f"- **{len(entries)} entr(y/ies):** {reason}"
            )

            by_manifest = {}

            for item in entries:
                manifest = item.get(
                    "manifest",
                    "unknown manifest",
                )
                by_manifest[manifest] = (
                    by_manifest.get(manifest, 0) + 1
                )

            if by_manifest:
                manifest_text = ", ".join(
                    f"`{name}` ({count})"
                    for name, count in sorted(by_manifest.items())
                )
                lines.append(
                    f"  - Manifest(s): {manifest_text}"
                )

            examples = list(dict.fromkeys(
                item.get("dependency", "unknown")
                for item in entries
            ))[:5]

            if examples:
                example_text = ", ".join(
                    f"`{name}`" for name in examples
                )
                lines.append(
                    f"  - Examples: {example_text}"
                )

    # Explain the assessment status.
    if assessment == "Complete":
        interpretation = (
            f"OSV checked all {checked} unique package versions "
            "identified by the retrieved supported manifests. "
            "No dependency entries were skipped."
        )

    elif assessment == "No dependencies identified":
        interpretation = (
            "No dependency entries were identified in the retrieved "
            "manifests, so no OSV package queries were made."
        )

    else:
        interpretation = (
            f"OSV checked {checked_for_coverage} of {total_entries} "
            f"identified dependency entries ({coverage:.1f}% coverage). "
            f"{skipped_count} entries were skipped or unresolved and "
            "are not included in the vulnerability result."
        )

    if unretrieved:
        interpretation += (
            f" {len(unretrieved)} manifest(s) or location(s) were not retrieved; "
            "their dependencies are not counted in the coverage figure."
        )

    lines.extend([
        "",
        "### What this scan means",
        interpretation,
        "This assessment covers the supported manifests retrieved by "
        "the repository scan; it does not guarantee that every "
        "dependency in the repository was discovered. A package with "
        "no matching OSV record is not guaranteed to be secure. "
        "This report reflects the OSV data returned at scan time and "
        "covers only the exact versions successfully submitted to OSV.",
    ])

    return "\n".join(lines)
