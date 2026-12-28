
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


def _advisory_identity(advisory: dict) -> set[str]:
    """Return OSV identifiers that can establish advisory aliases."""
    identifiers = set()
    if not isinstance(advisory, dict):
        return identifiers

    advisory_id = advisory.get("id")
    if isinstance(advisory_id, str) and advisory_id.strip():
        identifiers.add(advisory_id.strip().upper())

    aliases = advisory.get("aliases", [])
    if isinstance(aliases, list):
        identifiers.update(
            value.strip().upper()
            for value in aliases
            if isinstance(value, str) and value.strip()
        )

    return identifiers


def _group_findings(findings: list[dict]) -> list[dict]:
    """Merge records for the same package/version when OSV IDs alias."""
    groups: dict[tuple[str, str, str], list[dict]] = {}

    for item in findings:
        ecosystem = item.get("ecosystem")
        package = item.get("package")
        version = item.get("version")
        if not all((ecosystem, package, version)):
            continue
        key = (str(ecosystem), str(package).lower(), str(version))
        groups.setdefault(key, []).append(item)

    merged = []
    for package_key, records in groups.items():
        parent: dict[str, str] = {}

        def find(value: str) -> str:
            parent.setdefault(value, value)
            if parent[value] != value:
                parent[value] = find(parent[value])
            return parent[value]

        def union(left: str, right: str) -> None:
            root_left, root_right = find(left), find(right)
            if root_left != root_right:
                parent[root_right] = root_left

        record_ids = []
        for record in records:
            advisory = record.get("advisory", {})
            if not isinstance(advisory, dict):
                advisory = {}
            ids = _advisory_identity(advisory)
            if not ids:
                ids = {"UNKNOWN:" + str(id(record))}
            ids = sorted(ids)
            for identifier in ids:
                find(identifier)
            for identifier in ids[1:]:
                union(ids[0], identifier)
            record_ids.append((record, ids))

        components: dict[str, list[dict]] = {}
        for record, ids in record_ids:
            components.setdefault(find(ids[0]), []).append(record)

        for component in components.values():
            advisories = [
                record.get("advisory", {})
                if isinstance(record.get("advisory"), dict) else {}
                for record in component
            ]
            identifiers = sorted({
                str(identifier).strip()
                for advisory in advisories
                for identifier in [advisory.get("id"), *(advisory.get("aliases", []) if isinstance(advisory.get("aliases", []), list) else [])]
                if isinstance(identifier, str) and identifier.strip()
            })
            primary = next(
                (advisory for advisory in advisories
                 if not advisory.get("details_unavailable")),
                advisories[0],
            )
            merged.append({
                "ecosystem": package_key[0],
                "package": component[0].get("package"),
                "version": package_key[2],
                "advisory": primary,
                "identifiers": identifiers or ["Unknown ID"],
            })

    return merged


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

    grouped_findings = _group_findings(valid_findings)
    vulnerable_packages = {
        (item["ecosystem"], str(item["package"]).lower(), item["version"])
        for item in grouped_findings
    }
    distinct_records = grouped_findings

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

    # Display one entry per package/version/advisory identity. GHSA, PYSEC,
    # and CVE IDs that OSV explicitly lists as aliases remain visible.
    if grouped_findings:
        lines.extend(["", "### Vulnerabilities"])

        for item in grouped_findings:
            ecosystem = item["ecosystem"]
            package = item["package"]
            version = item["version"]
            advisory = item["advisory"]
            identifiers = item["identifiers"]
            primary_id = identifiers[0]

            summary = (
                advisory.get("summary")
                or "No summary supplied by OSV."
            )
            summary = str(summary).replace("\n", " ")
            id_text = ", ".join(f"`{value}`" for value in identifiers)

            lines.extend([
                f"#### {primary_id} — `{package}=={version}`",
                f"- **Advisory identifier(s):** {id_text}",
                f"- **Ecosystem:** {ecosystem}",
                f"- **Summary:** {summary[:500]}",
            ])

            fixed = _osv_fixed_versions(advisory)
            if fixed:
                fixed_text = ", ".join(
                    f"`{fixed_version}`" for fixed_version in fixed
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
        "### How to read these results",
        "- **Dependency entries identified** counts unique exact package/version "
        "records plus unresolved entries that could not be matched to a resolved version. "
        "Unpinned declarations are reconciled against retrieved exact-version records "
        "with the same normalized package name.",
        "- **Exact package versions checked** counts package/version records submitted "
        "successfully to OSV. OSV findings are advisory records, not a count of affected packages.",
        "- **Assessment coverage** is checked package versions divided by identified "
        "dependency entries. Skipped and unretrieved dependencies are not treated as clean.",
        "- **Packages with OSV findings** counts distinct affected package/version pairs. "
        "**Distinct package/advisory records** merges records only when OSV explicitly "
        "links their IDs through its alias fields; all identifiers are retained below.",
        "- **Partial** means some identified dependencies were not checked or some "
        "supported manifests could not be retrieved. It does not mean a vulnerability was found.",
        interpretation,
        "This assessment covers the supported manifests retrieved by "
        "the repository scan; it does not guarantee that every "
        "dependency in the repository was discovered. A package with "
        "no matching OSV record is not guaranteed to be secure. "
        "This report reflects the OSV data returned at scan time and "
        "covers only the exact versions successfully submitted to OSV.",
    ])

    return "\n".join(lines)
